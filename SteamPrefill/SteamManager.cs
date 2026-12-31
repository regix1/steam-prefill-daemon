namespace SteamPrefill
{
#nullable enable annotations

    public sealed class SteamManager : IDisposable
    {
        private readonly IAnsiConsole _ansiConsole;
        private readonly DownloadArguments _downloadArgs;

        private readonly Steam3Session _steam3;
        private readonly CdnPool _cdnPool;

        private readonly Func<IPrefillProgress, DownloadHandler> _download;
        // One catalog preparation at a time: recent games, a run's preparation, an estimate.  The library
        // load and the cache check do not take it, so they answer while an estimate downloads manifests.
        // Lock order: take _preparation before _appInfoHandler.AppDetailsLock, and never wait on _preparation while
        // holding AppDetailsLock.  AppDetailsLock guards every AppInfo.Depots list and the two counts below; no hold of
        // it here awaits a Steam request, a manifest download or a chunk download.
        [SuppressMessage("Usage", "CA2213:Disposable fields should be disposed", Justification = "A read can still hold it when a log out disposes the manager, and it owns no handle.")]
        private readonly SemaphoreSlim _preparation = new(1, 1);

        // The number of BuildChunkDownloadQueueAsync calls running, each of which reads and writes the manifest
        // cache folder.  Raised under AppDetailsLock just before the call and lowered when it ends, so ClearCache,
        // which reads it under the same lock, never deletes the folder while a manifest phase uses it.
        private int _manifestPhases;

        // The number of metadata loads between the start of RetrieveAppMetadataAsync and the return of their app
        // lookup.  A clear in between would drop the game a load is merging DLC depots into, and the
        // load would then refetch it alone and report it without them.  Raised and read like _manifestPhases.
        private int _detailLoads;
        private readonly DepotHandler _depotHandler;
        private readonly AppInfoHandler _appInfoHandler;
        private readonly TimeProvider _clock;

        // Replaced at the start of every prefill rather than created once. In daemon mode one manager
        // serves many prefill commands, so a single instance accumulated across all of them: the
        // summary reported the container's whole lifetime, and its stopwatch measured from process
        // start. A one-game run could report "4 updated, 13 failed" and the failure count climbed by
        // one on every run forever, which made a caller unable to tell what THIS run did.
        private readonly AsyncLocal<PrefillSummaryResult> _summary = new();
        private PrefillSummaryResult _prefillSummaryResult { get => _summary.Value; set => _summary.Value = value; }
        private readonly CallbackProgress _progress;
        private readonly AsyncLocal<IPrefillProgress> _runProgress = new();

        public bool IsAuthenticated => _steam3.IsAuthenticated;
        internal string Username => _steam3.Username;
        internal DateTime? AuthExpiryUtc => _steam3.AuthExpiryUtc;
        public event Action<EResult?> AuthenticationLost
        {
            add => _steam3.AuthenticationLost += value;
            remove => _steam3.AuthenticationLost -= value;
        }

        public SteamManager(IAnsiConsole ansiConsole, DownloadArguments downloadArgs, ISteamAuthProvider? authProvider = null, IPrefillProgress? progress = null, Action<Action>? commitCredentials = null, TimeProvider? clock = null, AutoLoginCredentials? sentLogin = null)
            : this(ansiConsole, downloadArgs, new Steam3Session(ansiConsole, authProvider, commitCredentials, sentLogin: sentLogin), progress, clock: clock)
        {
        }

        /// <summary>
        /// Takes the Steam session and the handlers built on top of it, so that a caller can supply handlers that
        /// don't need a connection to Steam.  Anything not supplied is built the same way the public constructor builds it.
        /// </summary>
        internal SteamManager(
            IAnsiConsole ansiConsole,
            DownloadArguments downloadArgs,
            Steam3Session steam3,
            IPrefillProgress progress = null,
            CdnPool cdnPool = null,
            AppInfoHandler appInfoHandler = null,
            DepotHandler depotHandler = null,
            Func<IPrefillProgress, DownloadHandler> download = null,
            TimeProvider? clock = null)
        {
            _ansiConsole = ansiConsole;
            _downloadArgs = downloadArgs;
            var output = progress ?? NullProgress.Instance;
            var callbacks = new CallbackProgress();
            callbacks.LogReceived += (level, message) => (_runProgress.Value ?? output).OnLog(level, message);
            callbacks.OperationStarted += name => (_runProgress.Value ?? output).OnOperationStarted(name);
            callbacks.OperationCompleted += (name, elapsed) => (_runProgress.Value ?? output).OnOperationCompleted(name, elapsed);
            callbacks.AppStarted += app => (_runProgress.Value ?? output).OnAppStarted(app);
            callbacks.DownloadProgressUpdated += value => (_runProgress.Value ?? output).OnDownloadProgress(value);
            callbacks.AppCompleted += (app, result) => (_runProgress.Value ?? output).OnAppCompleted(app, result);
            callbacks.PrefillCompleted += summary => (_runProgress.Value ?? output).OnPrefillCompleted(summary);
            callbacks.ErrorOccurred += (message, error) => (_runProgress.Value ?? output).OnError(message, error);
            _progress = callbacks;

            _steam3 = steam3;
            _cdnPool = cdnPool ?? new CdnPool(_ansiConsole, _steam3);
            _appInfoHandler = appInfoHandler ?? new AppInfoHandler(_ansiConsole, _steam3, _steam3.LicenseManager);
            _download = download ?? (sink => new DownloadHandler(_ansiConsole, _cdnPool, sink));
            _depotHandler = depotHandler ?? new DepotHandler(_ansiConsole, _steam3, _appInfoHandler, _cdnPool);
            _clock = clock ?? TimeProvider.System;
        }

        #region Startup + Shutdown

        /// <summary>
        /// Logs the user into the Steam network, and retrieves available CDN servers and account licenses.
        ///
        /// Required to be called first before using SteamManager class.
        /// </summary>
        public async Task InitializeAsync(CancellationToken cancellationToken = default)
        {
            var timer = Stopwatch.StartNew();
            _ansiConsole.LogMarkupLine("Starting login!");

            await _steam3.LoginToSteamAsync(cancellationToken);
            await _steam3.WaitForLicenseCallback(cancellationToken);

            _ansiConsole.LogMarkupLine("Steam session initialization complete!", timer);
            // White spacing + a horizontal rule to delineate that initialization has completed
            _ansiConsole.WriteLine();
            _ansiConsole.Write(new Rule());

        }

        public void Shutdown()
        {
            _steam3.Disconnect();
        }

        public void Dispose()
        {
            _steam3.Dispose();
        }

        #endregion

        #region Prefill

        /// <summary>
        /// Given a list of AppIds, determines which apps require updates, and downloads the required depots.  By default,
        /// it will always include apps chosen by the select-apps command.
        /// </summary>
        /// <param name="downloadAllOwnedGames">If set to true, all games owned by the user will be downloaded</param>
        /// <param name="prefillRecentGames">If set to true, games played in the last 2 weeks will be downloaded</param>
        /// <param name="prefillPopularGames">If set to a value > 0, the most popular N games will be downloaded</param>
        /// <param name="prefillRecentlyPurchasedGames">If set to true, games purchased in the last 2 weeks will be downloaded</param>
        [SuppressMessage("Design", "CA1068", Justification = "Preserves existing positional cancellation callers.")]
        public async Task DownloadMultipleAppsAsync(bool downloadAllOwnedGames, bool prefillRecentGames,
                                                    int? prefillPopularGames, bool prefillRecentlyPurchasedGames,
                                                    CancellationToken cancellationToken = default, IPrefillProgress? progress = null,
                                                    IReadOnlyList<uint>? appIds = null, DownloadArguments? arguments = null)
        {
            _runProgress.Value = progress;
            var run = PrefillRun.Current.Value;
            var downloadArgs = arguments ?? run?.Arguments ?? new DownloadArguments
            {
                Force = _downloadArgs.Force,
                MaxConcurrentRequests = _downloadArgs.MaxConcurrentRequests,
                OperatingSystems = _downloadArgs.OperatingSystems.ToList(),
                Architecture = _downloadArgs.Architecture,
                Language = _downloadArgs.Language,
                TransferSpeedUnit = _downloadArgs.TransferSpeedUnit
            };
            using var downloadHandler = _download(progress ?? _progress);
            // Every Steam call below waits on a session that is already gone, so the run would otherwise
            // sit silent until the caller's stall timeout instead of reporting why nothing downloaded.
            if (!_steam3.IsAuthenticated)
            {
                throw new SteamConnectionException(SteamFailure.AuthLost);
            }

            // This run's counters and its own elapsed clock. Without this the summary carries every
            // earlier prefill in the same daemon process.
            _prefillSummaryResult = new PrefillSummaryResult();

            // Building out the list of AppIds to download
            // Only include previously selected apps if no specific filter is being used
            // When using filters like "recently purchased" or "recent games", users expect ONLY those games
            var hasSpecificFilter = downloadAllOwnedGames || prefillRecentGames || prefillPopularGames != null || prefillRecentlyPurchasedGames;
            await _preparation.WaitAsync(cancellationToken);
            List<uint> distinctAppIds;
            List<AppInfo> availableGames;
            try
            {
                var appIdsToDownload = appIds?.ToList() ?? (hasSpecificFilter ? new List<uint>() : LoadPreviouslySelectedApps());
                // Before the presets below add theirs, because only these were picked.
                _appInfoHandler.StartLoad(appIdsToDownload);
                if (downloadAllOwnedGames)
                {
                    appIdsToDownload.AddRange(_steam3.LicenseManager.AllOwnedAppIds);
                }
                if (prefillRecentGames)
                {
                    var recentGames = await _appInfoHandler.GetRecentlyPlayedGamesAsync(cancellationToken);
                    appIdsToDownload.AddRange(recentGames.Select(e => (uint)e.appid));
                }
                if (prefillPopularGames != null)
                {
                    var popularGames = (await SteamChartsService.MostPlayedByDailyPlayersAsync(
                                           _ansiConsole,
                                           cancellationToken))
                                       .Take(prefillPopularGames.Value)
                                       .Select(e => e.AppId);
                    appIdsToDownload.AddRange(popularGames);
                }
                var recentApps = new List<uint>();
                if (prefillRecentlyPurchasedGames)
                {
                    recentApps = _steam3.LicenseManager.GetRecentlyPurchasedAppIds(14);
                    appIdsToDownload.AddRange(recentApps);
                }

                // AppIds can potentially be added twice when building out the full list of ids
                distinctAppIds = appIdsToDownload.Distinct().ToList();

                // Report progress for metadata retrieval (can be slow for large libraries)
                _progress.OnLog(LogLevel.Info, $"Loading metadata for {distinctAppIds.Count} apps...");
                await StartFreshLoadAsync(distinctAppIds, cancellationToken);
                try
                {
                    await _appInfoHandler.RetrieveAppMetadataAsync(
                        distinctAppIds,
                        cancellationToken: cancellationToken);
                    _progress.OnLog(LogLevel.Info, $"Metadata loaded for {distinctAppIds.Count} apps");

                    // Whitespace divider
                    _ansiConsole.WriteLine();

                    availableGames = await _appInfoHandler.GetAvailableGamesByIdAsync(
                        distinctAppIds,
                        cancellationToken);
                }
                finally { Interlocked.Decrement(ref _detailLoads); }
                if (prefillRecentlyPurchasedGames)
                {
                    // Verbose logging for recently purchased games
                    _ansiConsole.LogMarkupVerbose("[bold yellow]Recently purchased games (last 2 weeks):[/]");
                    foreach (AppInfo app in availableGames.Where(e => recentApps.Contains(e.AppId)))
                    {
                        // A license list that arrived since the dates were read can lack this game.
                        if (_steam3.LicenseManager.GetPurchaseDateForApp(app.AppId) is DateTime purchaseDate)
                        {
                            _ansiConsole.LogMarkupVerbose($"  {Green(app.Name.EscapeMarkup()).PadRight(35)} - Purchased: {LightYellow(purchaseDate.ToLocalTime().ToString("yyyy-MM-dd"))}");
                        }
                    }
                }
                if (run != null) availableGames = distinctAppIds.Join(availableGames, id => id, app => app.AppId, (_, app) => app).ToList();
                // Only the games, because an app without a result makes the run look as if it had stopped early.
                if (run != null && !run.Progress.Snapshot.SelectionResolved)
                    run.Progress.ResolveSelection(availableGames.Select(app => app.AppId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                _progress.OnLog(LogLevel.Info, $"Starting prefill of {availableGames.Count} games");
            }
            finally { _preparation.Release(); }

            await DownloadAppsAsync(
                availableGames,
                async (app, token) =>
                {
                    try { await DownloadSingleAppAsync(app, downloadArgs, downloadHandler, token); }
                    finally { if (run != null) await run.ReleaseAsync(token); }
                },
                (app, e) =>
                {
                    // Need to catch any exceptions that might happen during a single download, so that the other apps won't be affected
                    _ansiConsole.LogMarkupLine(Red($"Unexpected download error : {e.Message.EscapeMarkup()}  Skipping app..."));
                    _ansiConsole.MarkupLine("");
                    FileLogger.LogException(e);

                    // Also report it through the progress channel. The two lines above reach the
                    // console and app.log only, so a caller driving this over the daemon socket saw
                    // an app fail with no reason for it anywhere, and the run still summarized as a
                    // completion. Named app and exception type, because "Skipping app..." on its own
                    // does not say which app or why.
                    _progress.OnLog(
                        LogLevel.Error,
                        $"Prefill failed for {app.Name}: {e.GetType().Name} - {e.Message}");

                    _prefillSummaryResult.FailedApps++;
                    _progress.OnAppCompleted(new AppDownloadInfo { AppId = app.AppId, Name = app.Name }, AppDownloadResult.Failed);
                },
                cancellationToken);
            PrintUnownedApps(distinctAppIds);

            cancellationToken.ThrowIfCancellationRequested();

            _ansiConsole.LogMarkupLine("Prefill complete!");
            _prefillSummaryResult.RenderSummaryTable(_ansiConsole);

            // Notify completion via progress interface
            cancellationToken.ThrowIfCancellationRequested();
            _progress.OnPrefillCompleted(new PrefillSummary
            {
                TotalApps = _prefillSummaryResult.AlreadyUpToDate + _prefillSummaryResult.Updated + _prefillSummaryResult.FailedApps,
                UpdatedApps = _prefillSummaryResult.Updated,
                AlreadyUpToDate = _prefillSummaryResult.AlreadyUpToDate,
                FailedApps = _prefillSummaryResult.FailedApps,
                TotalBytesTransferred = (long)_prefillSummaryResult.TotalBytesTransferred.Bytes,
                TotalTime = _prefillSummaryResult.PrefillElapsedTime.Elapsed
            });
        }

        internal static async Task DownloadAppsAsync<TApp>(
            IEnumerable<TApp> apps,
            Func<TApp, CancellationToken, Task> downloadAppAsync,
            Action<TApp, Exception> onDownloadFailure,
            CancellationToken cancellationToken)
        {
            foreach (var app in apps)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    await downloadAppAsync(app, cancellationToken);
                }
                catch (SteamConnectionException)
                {
                    throw;
                }
                catch (Exception e) when (e is LancacheNotFoundException || e is InfiniteLoopException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    onDownloadFailure(app, e);
                }
            }
        }

        /// <summary>
        /// Reads the app's depots and filters them by the arguments.  Skipped holds the depots the filter left out because the app
        /// that lends them has no details.  Unread is asked after the filter, because the filter itself asks for apps the account
        /// does not own.
        /// </summary>
        private async Task<(List<DepotInfo> Depots, List<DepotInfo> Filtered, List<DepotInfo> Skipped, bool Unread)> ReadFilteredDepotsAsync(
            DownloadArguments arguments, AppInfo app, CancellationToken cancellationToken)
        {
            (List<DepotInfo> depots, bool unread) = await _appInfoHandler.ReadDepotsAsync(app, cancellationToken);
            (List<DepotInfo> filtered, List<DepotInfo> skipped) = await _depotHandler.FilterDepotsToDownloadAsync(arguments, depots, cancellationToken);
            return (depots, filtered, skipped, unread || _appInfoHandler.HasUnreadDetails(app, depots));
        }

        private async Task DownloadSingleAppAsync(AppInfo appInfo, DownloadArguments downloadArgs, DownloadHandler downloadHandler, CancellationToken cancellationToken = default)
        {
            var run = PrefillRun.Current.Value;
            if (run != null)
            {
                var claim = run.Claims.TryClaim(run.OperationId, new[] { "app:" + appInfo.AppId });
                if (claim == null)
                {
                    _progress.OnAppCompleted(new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, Reason = "skippedOverlap" }, AppDownloadResult.Skipped);
                    return;
                }
                run.Hold(claim);
            }
            await _preparation.WaitAsync(cancellationToken);
            List<DepotInfo> filteredDepots;
            List<QueuedRequest> chunkDownloadQueue = null;
            List<DepotInfo> skippedDepots = null;
            string unreadReason = null;
            var linkedDepotsResolved = false;
            // Dry-run and bootstrap never download, so force keeps their mode.
            var incrementalMode = downloadArgs.Force
                && downloadArgs.Mode is not (IncrementalPrefillMode.DryRun or IncrementalPrefillMode.Bootstrap)
                ? IncrementalPrefillMode.Full
                : downloadArgs.Mode;
            try
            {
                (_, filteredDepots, _, bool unread) = await ReadFilteredDepotsAsync(downloadArgs, appInfo, cancellationToken);
                if (unread)
                {
                    unreadReason = new SteamConnectionException(SteamFailure.GameDetailsUnavailable).ErrorCode;
                }
                // A missing DLC costs only its own files.  An app without its own details has no depots.
                if (unreadReason != null && filteredDepots.Empty())
                {
                    _prefillSummaryResult.FailedApps++;
                    _progress.OnAppCompleted(
                        new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, Reason = unreadReason },
                        AppDownloadResult.Failed);
                    return;
                }
                if (filteredDepots.Empty())
                {
                    _ansiConsole.LogMarkupLine($"Starting {Cyan(appInfo)}  {LightYellow("No depots to download.  Current arguments filtered all depots")}");
                    _progress.OnAppCompleted(
                        new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, TotalBytes = 0 },
                        AppDownloadResult.NoDepotsToDownload);
                    return;
                }

                var requiredDepotCount = filteredDepots.Count;
                await _depotHandler.BuildLinkedDepotInfoAsync(filteredDepots, cancellationToken);
                linkedDepotsResolved = filteredDepots.Count == requiredDepotCount && unreadReason == null;
                if (filteredDepots.Empty())
                {
                    _ansiConsole.LogMarkupError($"Required linked depots for {Cyan(appInfo)} could not be resolved");
                    _prefillSummaryResult.FailedApps++;
                    _progress.OnAppCompleted(
                        new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, TotalBytes = 0 },
                        AppDownloadResult.Failed);
                    return;
                }

                // Get the full file list for each depot, and queue up the required chunks
                // We do this before the up-to-date check so we can report accurate sizes for cached games
                await _cdnPool.PopulateAvailableServersAsync(cancellationToken);

                if (run != null)
                {
                    var claim = run.Claims.TryClaim(run.OperationId, filteredDepots.Select(depot => "depot:" + depot.DepotId));
                    if (claim == null)
                    {
                        _progress.OnAppCompleted(new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, Reason = "skippedOverlap" }, AppDownloadResult.Skipped);
                        return;
                    }
                    run.Hold(claim);
                }
                await _appInfoHandler.AppDetailsLock.WaitAsync(cancellationToken);
                Interlocked.Increment(ref _manifestPhases);
                _appInfoHandler.AppDetailsLock.Release();
                try
                {
                    await _ansiConsole.StatusSpinner().StartAsync(
                        "Fetching depot manifests...",
                        async _ =>
                        {
                            (chunkDownloadQueue, skippedDepots) = await _depotHandler.BuildChunkDownloadQueueAsync(
                                filteredDepots,
                                incrementalMode,
                                downloadArgs.CacheGeneration,
                                stageBaseline: true,
                                cancellationToken: cancellationToken);
                        });
                }
                finally { Interlocked.Decrement(ref _manifestPhases); }
            }
            finally { _preparation.Release(); }
            if (skippedDepots.Any())
            {
                _ansiConsole.LogMarkupError(
                    $"{LightYellow(skippedDepots.Count)} depots for {Cyan(appInfo)} could not be downloaded");

                // Also report it through the progress channel. This path does not throw, so nothing
                // writes it to the log file either, and the console line above is the only record. A
                // caller driving the daemon over its socket therefore saw an app counted as failed
                // with no reason anywhere, which is the most common way a prefill "does nothing".
                _progress.OnLog(
                    LogLevel.Warning,
                    $"{skippedDepots.Count} of {filteredDepots.Count + skippedDepots.Count} depots for {appInfo.Name} "
                        + "could not be downloaded: their manifests could not be fetched.");
                // Every depot failed — nothing left to queue. That is a manifest failure, not a filter exclusion.
                if (filteredDepots.Empty())
                {
                    _prefillSummaryResult.FailedApps++;
                    _progress.OnAppCompleted(
                        new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, TotalBytes = 0 },
                        AppDownloadResult.Failed);
                    return;
                }
            }

            if (filteredDepots.Empty())
            {
                _ansiConsole.LogMarkupLine($"Starting {Cyan(appInfo)}  {LightYellow("No depots to download.  Current arguments filtered all depots")}");
                _progress.OnAppCompleted(
                    new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, TotalBytes = 0 },
                    AppDownloadResult.NoDepotsToDownload);
                return;
            }

            var totalBytes = ByteSize.FromBytes(chunkDownloadQueue.Sum(e => e.CompressedLength));

            // Build depot manifest info for cache tracking
            var depotManifests = filteredDepots
                .Where(d => d.ManifestId.HasValue)
                .Select(d => new DepotManifestInfo
                {
                    DepotId = d.DepotId,
                    ManifestId = d.ManifestId!.Value,
                    TotalBytes = chunkDownloadQueue.Where(request => request.DepotId == d.DepotId).Sum(request => request.CompressedLength)
                })
                .ToList();

            // We will want to re-download the entire app, if any of the depots have been updated
            if (downloadArgs.Force == false && linkedDepotsResolved && !skippedDepots.Any() &&
                _depotHandler.AppIsUpToDate(filteredDepots, run?.CacheSnapshot == true ? run.Options.CachedDepots : null))
            {
                _prefillSummaryResult.AlreadyUpToDate++;
                var cachedAppInfo = new AppDownloadInfo
                {
                    AppId = appInfo.AppId,
                    Name = appInfo.Name,
                    TotalBytes = (long)totalBytes.Bytes,
                    Depots = depotManifests
                };
                // Notify app started so frontend can animate the cached game
                _progress.OnAppStarted(cachedAppInfo);
                _progress.OnAppCompleted(cachedAppInfo, AppDownloadResult.AlreadyUpToDate);
                _depotHandler.DiscardPendingBaselines(filteredDepots);
                return;
            }

            _ansiConsole.LogMarkupLine($"Starting {Cyan(appInfo)}");

            // Finally run the queued downloads
            var downloadTimer = Stopwatch.StartNew();

            // Notify that app download is starting
            var appDownloadInfo = new AppDownloadInfo
            {
                AppId = appInfo.AppId,
                Name = appInfo.Name,
                TotalBytes = (long)totalBytes.Bytes,
                Depots = depotManifests,
                Reason = unreadReason
            };
            _progress.OnAppStarted(appDownloadInfo);

            _ansiConsole.LogMarkupVerbose($"Downloading {Magenta(totalBytes.ToDecimalString())} from {LightYellow(chunkDownloadQueue.Count)} chunks");

            try
            {
                if (AppConfig.SkipDownloads || incrementalMode is IncrementalPrefillMode.DryRun or IncrementalPrefillMode.Bootstrap)
                {
                    _ansiConsole.MarkupLine("");
                    // Bootstrap writes no baseline for a depot with no success record and no recoverable manifest,
                    // so the run has to say so rather than report a plain skip.
                    var withoutBaseline = incrementalMode == IncrementalPrefillMode.Bootstrap
                        && !filteredDepots.All(depot => _depotHandler.HasBaseline(depot.DepotId, downloadArgs.CacheGeneration));
                    _progress.OnAppCompleted(
                        withoutBaseline
                            ? new AppDownloadInfo { AppId = appInfo.AppId, Name = appInfo.Name, TotalBytes = appDownloadInfo.TotalBytes, Depots = depotManifests, Reason = "noBaseline" }
                            : appDownloadInfo,
                        AppDownloadResult.Skipped);
                    return;
                }

                var downloadSuccessful = await downloadHandler.DownloadQueuedChunksAsync(chunkDownloadQueue, downloadArgs,
                    appId: appInfo.AppId, appName: appInfo.Name, cancellationToken: cancellationToken);
                _prefillSummaryResult.TotalBytesTransferred += run == null ? totalBytes : ByteSize.FromBytes(run.Bytes(appInfo.AppId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                if (downloadSuccessful)
                {
                    if (!linkedDepotsResolved || skippedDepots.Any())
                    {
                        // Sibling depots were cached, but the app is still incomplete.
                        _prefillSummaryResult.FailedApps++;
                        _progress.OnAppCompleted(appDownloadInfo, AppDownloadResult.Failed);
                    }
                    else
                    {
                        var item = run == null ? null : new RunItemSnapshot
                        {
                            AppId = appInfo.AppId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                            Name = appInfo.Name,
                            State = "completed",
                            Result = "completed",
                            TotalBytes = appDownloadInfo.TotalBytes,
                            BytesTransferred = run.Bytes(appInfo.AppId.ToString(System.Globalization.CultureInfo.InvariantCulture))
                        };
                        var committed = false;
                        _steam3.WhileAuthenticated(() => committed = _depotHandler.MarkDownloadAsSuccessful(filteredDepots, run?.Progress, item, downloadArgs.CacheGeneration), cancellationToken);
                        if (!committed) return;
                        _prefillSummaryResult.Updated++;
                        if (run == null) _progress.OnAppCompleted(appDownloadInfo, AppDownloadResult.Success);

                        // Logging some metrics about the download
                        _ansiConsole.LogMarkupLine($"Finished in {LightYellow(downloadTimer.FormatElapsedString())} - {Magenta(totalBytes.CalculateBitrate(downloadTimer))}");
                        _ansiConsole.WriteLine();
                    }
                }
                else
                {
                    _prefillSummaryResult.FailedApps++;
                    _progress.OnAppCompleted(appDownloadInfo, AppDownloadResult.Failed);
                }
                downloadTimer.Stop();
            }
            finally
            {
                _depotHandler.DiscardPendingBaselines(filteredDepots);
            }
        }

        #endregion

        #region Select Apps

        public void SetAppsAsSelected(List<TuiAppInfo> tuiAppModels)
        {
            List<uint> selectedAppIds = tuiAppModels.Where(e => e.IsSelected)
                                                    .Select(e => UInt32.Parse(e.AppId))
                                                    .ToList();
            string json = JsonSerializer.Serialize(selectedAppIds, SerializationContext.Default.ListUInt32);
            lock (SelectedAppsLock)
            {
                // A reader sees the old file or the new one whole, never a half-written one.
                string tempPath = AppConfig.UserSelectedAppsPath + ".tmp";
                try
                {
                    File.WriteAllText(tempPath, json);
                    File.Move(tempPath, AppConfig.UserSelectedAppsPath, overwrite: true);
                }
                catch
                {
                    // A failed save leaves no partial copy in the config folder.
                    if (File.Exists(tempPath)) File.Delete(tempPath);
                    throw;
                }
            }

            _ansiConsole.LogMarkupLine($"Selected {Magenta(selectedAppIds.Count)} apps to prefill!  ");
        }

        public List<uint> LoadPreviouslySelectedApps() => LoadPreviouslySelectedApps(AppConfig.UserSelectedAppsPath);

        internal List<uint> LoadPreviouslySelectedApps(string path)
        {
            string json;
            lock (SelectedAppsLock)
            {
                try
                {
                    json = File.ReadAllText(path);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return new List<uint>();
                }
            }

            return JsonSerializer.Deserialize(json, SerializationContext.Default.ListUInt32);
        }

        // The socket server handles clients concurrently, so saves and reads of the selection file take turns.
        private static readonly object SelectedAppsLock = new object();

        /// <summary>
        /// Populates the internal cache with externally provided cached depot manifest data.
        /// This allows the daemon to know which games are already cached without having downloaded them in this session.
        /// Used by lancache-manager to restore cache state after daemon restart.
        /// </summary>
        /// <param name="cachedDepots">List of cached depot info with depot ID and manifest ID</param>
        public void SetCachedManifests(IEnumerable<(uint DepotId, ulong ManifestId)> cachedDepots)
        {
            _depotHandler.SetCachedManifests(cachedDepots);
        }

        /// <summary>
        /// Clears all cached manifests from the internal cache.
        /// This forces all games to be re-evaluated on the next prefill.
        /// Used by lancache-manager when clearing the prefill cache database.
        /// </summary>
        /// <returns>The number of depots that were cleared</returns>
        public int ClearCachedManifests()
        {
            return _depotHandler.ClearCachedManifests();
        }

        internal IncrementalBaselineStore BaselineStore => _depotHandler.BaselineStore;


        /// <summary>
        /// Gets status information for selected apps including download sizes.
        /// </summary>
        public async Task<List<AppStatus>> GetSelectedAppsStatusAsync(
            List<uint> appIds,
            List<CachedDepotInput>? cachedDepots = null,
            IReadOnlyList<OperatingSystem>? operatingSystems = null,
            CancellationToken cancellationToken = default)
        {
            var statusArguments = StatusArguments(operatingSystems);
            await _preparation.WaitAsync(cancellationToken);
            try
            {
                // Force-refresh app metadata for these specific apps to ensure accurate size calculations
                List<AppInfo> availableGames;
                _appInfoHandler.StartLoad(appIds);
                await StartFreshLoadAsync(appIds, cancellationToken);
                try
                {
                    await _appInfoHandler.RetrieveAppMetadataAsync(
                        appIds,
                        cancellationToken: cancellationToken);
                    await _cdnPool.PopulateAvailableServersAsync(cancellationToken);
                    availableGames = await _appInfoHandler.GetAvailableGamesByIdAsync(appIds, cancellationToken);
                }
                finally { Interlocked.Decrement(ref _detailLoads); }

                var appStatuses = new ConcurrentBag<AppStatus>();

                _ansiConsole.LogMarkupVerbose($"Getting status for {Magenta(availableGames.Count)} available games out of {Magenta(appIds.Count)} requested");

                // Build OS names string for error messages
                var selectedOsNames = string.Join(", ", statusArguments.OperatingSystems.Select(os => os.Name));

                Dictionary<uint, List<CachedDepotInput>>? cachedByApp = null;
                IReadOnlyCollection<string>? cachedManifests = null;
                if (cachedDepots != null)
                {
                    cachedByApp = cachedDepots
                        .GroupBy(depot => depot.AppId)
                        .ToDictionary(group => group.Key, group => group.ToList());
                    cachedManifests = cachedByApp.Values
                        .SelectMany(depots => depots)
                        .Select(depot => $"{depot.DepotId}:{depot.ManifestId}")
                        .ToHashSet(StringComparer.Ordinal);
                    _ansiConsole.LogMarkupVerbose($"Using {cachedDepots.Count} cached depot manifests from {cachedByApp.Count} app records for isUpToDate calculation");
                }

                // Set once Steam has left a sizing request unanswered with no answered Steam sizing since.
                var unansweredSizing = 0;
                await Parallel.ForEachAsync(
                    availableGames,
                    new ParallelOptions
                    {
                        MaxDegreeOfParallelism = 5,
                        CancellationToken = cancellationToken
                    },
                    async (app, loopToken) =>
                {
                    // Set once the app's manifests are read for its size.
                    var sizing = false;
                    try
                    {
                        (List<DepotInfo> depots, List<DepotInfo> filteredDepots, List<DepotInfo> skipped, bool unread) =
                            await ReadFilteredDepotsAsync(statusArguments, app, loopToken);
                        _ansiConsole.LogMarkupVerbose($"Processing {Cyan(app.Name.EscapeMarkup())}: {depots.Count} depots");
                        // Ends this app in the last arm below, as an app whose size could not be worked out.
                        if (unread || skipped.Any()) throw new UnknownAppException(app.AppId);
                        _ansiConsole.LogMarkupVerbose($"  Filtered to {filteredDepots.Count} depots");

                        // Check if game has no depots for the selected OS
                        if (filteredDepots.Count == 0 && depots.Count > 0)
                        {
                            // Game has depots but none match the selected OS
                            appStatuses.Add(new AppStatus
                            {
                                AppId = app.AppId,
                                Name = app.Name,
                                DownloadSize = 0,
                                IsUpToDate = false,
                                IsUnsupportedOs = true,
                                UnavailableReason = $"Not available for {selectedOsNames}",
                                UnavailableReasonCode = "unsupported-os"
                            });
                            return;
                        }

                        var requiredDepotCount = filteredDepots.Count;
                        await _depotHandler.BuildLinkedDepotInfoAsync(filteredDepots, loopToken);
                        var linkedDepotsResolved = filteredDepots.Count == requiredDepotCount;
                        if (filteredDepots.Count == 0)
                        {
                            appStatuses.Add(new AppStatus
                            {
                                AppId = app.AppId,
                                Name = app.Name,
                                DownloadSize = 0,
                                IsUpToDate = false,
                                UnavailableReason = "No downloadable depots",
                                UnavailableReasonCode = "no-depots"
                            });
                            return;
                        }

                        await _appInfoHandler.AppDetailsLock.WaitAsync(loopToken);
                        Interlocked.Increment(ref _manifestPhases);
                        _appInfoHandler.AppDetailsLock.Release();
                        List<QueuedRequest> allChunksForApp;
                        List<DepotInfo> skippedDepots;
                        bool asksSteam;
                        try
                        {
                            // Checked before sizing saves newly downloaded manifests to disk, so only an app that
                            // actually asked Steam clears an earlier unanswered sizing request.
                            asksSteam = filteredDepots.Any(depot => !ManifestHandler.ManifestIsCached(depot));
                            sizing = true;
                            (allChunksForApp, skippedDepots) = await _depotHandler.BuildChunkDownloadQueueAsync(
                                filteredDepots,
                                IncrementalPrefillMode.Full,
                                AppConfig.DefaultCacheGeneration,
                                cancellationToken: loopToken);
                        }
                        finally { Interlocked.Decrement(ref _manifestPhases); }
                        if (asksSteam)
                        {
                            Volatile.Write(ref unansweredSizing, 0);
                        }
                        // Every depot can be dropped while fetching manifests; the app still has files, so its
                        // size is reported as not worked out rather than up to date or having no depots.
                        if (filteredDepots.Count == 0)
                        {
                            appStatuses.Add(new AppStatus
                            {
                                AppId = app.AppId,
                                Name = app.Name,
                                DownloadSize = 0,
                                IsUpToDate = false,
                                UnavailableReason = "Failed to calculate size",
                                UnavailableReasonCode = "size-failed"
                            });
                            return;
                        }

                        var downloadSize = allChunksForApp.Sum(e => e.CompressedLength);

                        var isUpToDate = _downloadArgs.Force == false && linkedDepotsResolved
                            && _depotHandler.AppIsUpToDate(filteredDepots, cachedManifests);

                        // A depot that couldn't be fetched is removed from the list, so the depots left behind can all be
                        // cached and still leave the app incomplete.  A prefill counts this app as failed, so the status
                        // has to report it as needing a download instead of up to date.
                        if (skippedDepots.Any())
                        {
                            isUpToDate = false;
                        }

                        appStatuses.Add(new AppStatus
                        {
                            AppId = app.AppId,
                            Name = app.Name,
                            // The estimate leaves out what the run will skip.
                            DownloadSize = isUpToDate ? 0 : downloadSize,
                            IsUpToDate = isUpToDate
                        });
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    // Steam leaving one manifest request of this app's sizing unanswered costs this app its size, through
                    // the arm below, not every other app's answer.  Two in a row with no answered Steam sizing between
                    // them means Steam stopped answering, and each app left would wait out SteamKit's job timeout in turn,
                    // so it ends the estimate.  A lost sign-in, or Steam failing before the sizing, also ends it.
                    catch (SteamConnectionException ex) when (ex.Failure != null
                        && !(sizing && ex.Failure == SteamFailure.GameDetailsUnavailable
                            && Interlocked.Exchange(ref unansweredSizing, 1) == 0))
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        // Log the error so we can debug size calculation failures
                        _ansiConsole.LogMarkupError($"Failed to get size for {app.Name.EscapeMarkup()} ({app.AppId}): {ex.Message.EscapeMarkup()}");
                        FileLogger.LogException($"Failed to get app status for {app.Name.EscapeMarkup()}", ex);

                        // If we can't get info for an app, add it with zero size
                        appStatuses.Add(new AppStatus
                        {
                            AppId = app.AppId,
                            Name = app.Name,
                            DownloadSize = 0,
                            IsUpToDate = false,
                            UnavailableReason = "Failed to calculate size",
                            UnavailableReasonCode = "size-failed"
                        });
                    }
                });

                return appStatuses.OrderBy(a => a.Name).ToList();
            }
            finally { _preparation.Release(); }
        }

        private DownloadArguments StatusArguments(IReadOnlyList<OperatingSystem>? operatingSystems) => new DownloadArguments
        {
            Force = false,
            MaxConcurrentRequests = _downloadArgs.MaxConcurrentRequests,
            OperatingSystems = operatingSystems is { Count: > 0 }
                ? operatingSystems.ToList()
                : _downloadArgs.OperatingSystems.ToList(),
            Architecture = _downloadArgs.Architecture,
            Language = _downloadArgs.Language,
            TransferSpeedUnit = _downloadArgs.TransferSpeedUnit
        };


        /// <summary>
        /// Checks cache status by comparing cached depot manifests against Steam's current manifests.
        /// This allows accurate detection of which apps are truly up-to-date even when daemon restarts.
        /// </summary>
        [SuppressMessage("Design", "CA1068", Justification = "Preserves existing positional cancellation callers.")]
        public async Task<CacheStatusResult> CheckCacheStatusAsync(
            List<CachedDepotInput> cachedDepots,
            CancellationToken cancellationToken = default,
            List<uint>? appIds = null,
            List<CacheAppScope>? scope = null,
            DateTimeOffset? expiresAtUtc = null,
            int? version = null,
            IReadOnlyList<OperatingSystem>? operatingSystems = null,
            string cacheGeneration = AppConfig.DefaultCacheGeneration)
        {
            var requestedAppIds = (appIds ?? cachedDepots.Select(depot => depot.AppId)).Distinct().ToList();
            var versionTwo = version == 2;
            var statuses = new ConcurrentDictionary<uint, AppCacheStatus>();
            var deadlineReached = false;
            var statusArguments = StatusArguments(operatingSystems);

            AppCacheStatus Unknown(uint appId, string name, CacheReason reason) => new()
            {
                AppId = appId,
                Name = name,
                IsUpToDate = false,
                Outcome = CacheOutcome.Unknown,
                Reason = reason,
                DownloadSize = 0,
                OutdatedDepots = new List<OutdatedDepot>()
            };

            CacheStatusResult BuildResult()
            {
                if (versionTwo)
                {
                    foreach (var appId in requestedAppIds)
                    {
                        statuses.TryAdd(appId, Unknown(
                            appId,
                            "",
                            deadlineReached ? CacheReason.DeadlineReached : CacheReason.InvalidResult));
                    }

                    var ordered = requestedAppIds.Select(appId => statuses[appId]).ToList();
                    return new CacheStatusResult
                    {
                        Version = 2,
                        Apps = ordered,
                        Message = null
                    };
                }

                var legacy = statuses.Values
                    .Where(status => status.Outcome != CacheOutcome.Unknown)
                    .OrderBy(status => status.Name)
                    .Select(status => new AppCacheStatus
                    {
                        AppId = status.AppId,
                        Name = status.Name,
                        IsUpToDate = status.IsUpToDate,
                        DownloadSize = status.DownloadSize,
                        OutdatedDepots = status.OutdatedDepots
                    })
                    .ToList();
                var upToDate = legacy.Count(status => status.IsUpToDate);
                var needsUpdate = legacy.Count - upToDate;
                var totalDownloadSize = ByteSize.FromBytes(legacy.Sum(status => status.DownloadSize));
                return new CacheStatusResult
                {
                    Apps = legacy,
                    Message = $"{upToDate} apps up-to-date, {needsUpdate} need updates ({totalDownloadSize.ToDecimalString()} to download)"
                };
            }

            if (requestedAppIds.Count == 0)
            {
                return versionTwo
                    ? BuildResult()
                    : new CacheStatusResult
                    {
                        Apps = new List<AppCacheStatus>(),
                        Message = "No cached depots provided"
                    };
            }

            TimeSpan? reserveDelay = null;
            if (expiresAtUtc.HasValue)
            {
                reserveDelay = expiresAtUtc.Value - _clock.GetUtcNow() - TimeSpan.FromSeconds(2);
                if (reserveDelay <= TimeSpan.Zero)
                {
                    deadlineReached = true;
                    return BuildResult();
                }
            }

            using var reserveCancellation = reserveDelay.HasValue
                ? new CancellationTokenSource(reserveDelay.Value, _clock)
                : null;
            using var inspectionCancellation = reserveCancellation != null
                ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, reserveCancellation.Token)
                : null;
            var inspectionToken = inspectionCancellation?.Token ?? cancellationToken;
            try
            {
                inspectionToken.ThrowIfCancellationRequested();

                var cachedManifests = cachedDepots
                    .Select(depot => $"{depot.DepotId}:{depot.ManifestId}")
                    .ToHashSet(StringComparer.Ordinal);
                var cachedByDepot = cachedDepots
                    .GroupBy(depot => depot.DepotId)
                    .ToDictionary(group => group.Key,
                        group => group.Select(depot => depot.ManifestId).Distinct().ToArray());

                // Force-refresh app metadata for these specific apps to ensure accurate manifest info
                List<AppInfo> availableGames;
                _appInfoHandler.StartLoad(requestedAppIds);
                await StartFreshLoadAsync(requestedAppIds, inspectionToken);
                try
                {
                    await _appInfoHandler.RetrieveAppMetadataAsync(
                        requestedAppIds,
                        cancellationToken: inspectionToken);
                    if (!versionTwo)
                        await _cdnPool.PopulateAvailableServersAsync(inspectionToken);

                    availableGames = await _appInfoHandler.GetAvailableGamesByIdAsync(requestedAppIds, inspectionToken);
                }
                finally { Interlocked.Decrement(ref _detailLoads); }
                var gamesById = availableGames
                    .GroupBy(app => app.AppId)
                    .ToDictionary(group => group.Key, group => group.First());
                var authorityByApp = versionTwo
                    ? scope!.ToDictionary(item => item.AppId, item => item.Authority!.Value)
                    : null;

                _ansiConsole.LogMarkupVerbose($"Checking cache status for {Magenta(availableGames.Count)} available games out of {Magenta(requestedAppIds.Count)} requested");

                var loopOptions = new ParallelOptions
                {
                    MaxDegreeOfParallelism = 5,
                    CancellationToken = inspectionToken
                };
                var updates = new ConcurrentQueue<(uint AppId, AppInfo Game, List<DepotInfo> Depots, Func<long, AppCacheStatus> Checked)>();

                void InspectionFailed(uint app, AppInfo game, Exception ex)
                {
                    _ansiConsole.LogMarkupError($"Failed to check cache status for {game.Name.EscapeMarkup()} ({game.AppId})");
                    FileLogger.LogException($"Failed to check cache status for {game.Name.EscapeMarkup()}", ex);
                    // An unexpected failure answers InspectionFailed, also over the outcome stored before the sizing.
                    if (versionTwo)
                        statuses[app] = Unknown(app, game.Name, CacheReason.InspectionFailed);
                }

                await Parallel.ForEachAsync(
                    requestedAppIds,
                    loopOptions,
                    async (app, loopToken) =>
                {
                    loopToken.ThrowIfCancellationRequested();
                    if (!gamesById.TryGetValue(app, out var game))
                    {
                        if (versionTwo)
                            statuses.TryAdd(app, Unknown(app, "", CacheReason.MissingApp));
                        return;
                    }

                    try
                    {
                        (List<DepotInfo> depots, List<DepotInfo> filteredDepots, List<DepotInfo> skipped, bool unread) =
                            await ReadFilteredDepotsAsync(statusArguments, game, loopToken);
                        // Ends this app in the last arm below, as an app whose check failed.
                        if (unread || skipped.Any()) throw new UnknownAppException(app);
                        loopToken.ThrowIfCancellationRequested();

                        // Check if game has no depots for the selected OS
                        if (filteredDepots.Count == 0 && depots.Count > 0)
                        {
                            if (versionTwo)
                                statuses.TryAdd(app, Unknown(app, game.Name, CacheReason.UnsupportedOs));
                            return;
                        }

                        if (filteredDepots.Count == 0)
                        {
                            if (versionTwo)
                                statuses.TryAdd(app, Unknown(app, game.Name, CacheReason.NoContent));
                            return;
                        }

                        var requiredDepotCount = filteredDepots.Count;
                        await _depotHandler.BuildLinkedDepotInfoAsync(filteredDepots, loopToken);
                        loopToken.ThrowIfCancellationRequested();
                        if (filteredDepots.Count != requiredDepotCount)
                        {
                            if (versionTwo)
                                statuses.TryAdd(app, Unknown(app, game.Name, CacheReason.LinkedDepotUnavailable));
                            return;
                        }

                        if (filteredDepots.Any(depot => !depot.ManifestId.HasValue || depot.ManifestId.Value == 0))
                        {
                            if (versionTwo)
                                statuses.TryAdd(app, Unknown(app, game.Name, CacheReason.ManifestUnavailable));
                            return;
                        }

                        var authority = versionTwo ? authorityByApp![app] : CacheAuthority.Snapshot;
                        IReadOnlyCollection<string> suppliedPairs = authority == CacheAuthority.Empty
                            ? Array.Empty<string>()
                            : cachedManifests;
                        var suppliedPairsMatch = _depotHandler.AppIsUpToDate(filteredDepots, suppliedPairs);
                        CacheOutcome outcome;
                        CacheReason? reason = null;
                        if (authority == CacheAuthority.Absent)
                        {
                            if (suppliedPairsMatch || _depotHandler.AppIsUpToDate(filteredDepots))
                                outcome = CacheOutcome.Current;
                            else
                            {
                                outcome = CacheOutcome.Unknown;
                                reason = CacheReason.NoCacheEvidence;
                            }
                        }
                        else
                        {
                            outcome = suppliedPairsMatch ? CacheOutcome.Current : CacheOutcome.Outdated;
                        }

                        if (outcome == CacheOutcome.Unknown)
                        {
                            if (versionTwo)
                                statuses.TryAdd(app, Unknown(app, game.Name, reason!.Value));
                            return;
                        }

                        var outdatedDepots = new List<OutdatedDepot>();
                        if (outcome == CacheOutcome.Outdated)
                        {
                            foreach (var depot in filteredDepots)
                            {
                                var currentManifest = depot.ManifestId!.Value;
                                if (!cachedManifests.Contains($"{depot.DepotId}:{currentManifest}"))
                                {
                                    var storedManifests = cachedByDepot.GetValueOrDefault(depot.DepotId);
                                    outdatedDepots.Add(new OutdatedDepot
                                    {
                                        DepotId = depot.DepotId,
                                        CachedManifest = storedManifests is { Length: 1 } ? storedManifests[0] : 0,
                                        CurrentManifest = currentManifest
                                    });
                                }
                            }
                        }

                        AppCacheStatus Checked(long size) => new()
                        {
                            AppId = app,
                            Name = game.Name,
                            IsUpToDate = outcome == CacheOutcome.Current,
                            Outcome = outcome,
                            DownloadSize = size,
                            OutdatedDepots = outdatedDepots
                        };
                        // The outcome is proved here, so version 2 stores it before anything slow runs: a deadline that
                        // ends the check during the update sizing below keeps the app's outcome, with no size.
                        if (versionTwo)
                            statuses.TryAdd(app, Checked(0));

                        // Version 2 sizes an update only when every outdated depot has a baseline in the request's
                        // generation, and then counts only the chunks that baseline lacks: what an incremental run sends.
                        bool sizeUpdate;
                        try
                        {
                            sizeUpdate = outdatedDepots.Count > 0 && (!versionTwo
                                || outdatedDepots.All(depot => _depotHandler.HasBaseline(depot.DepotId, cacheGeneration)));
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            // A baseline that cannot be read costs the size, and never the outcome stored above.
                            LogUnsizedUpdate(game, ex);
                            sizeUpdate = false;
                        }
                        if (sizeUpdate)
                        {
                            // Sized in the loop below, once every app's outcome is proved, so a deadline during the sizing
                            // costs only sizes and never an outcome.
                            var outdatedDepotIds = outdatedDepots.Select(d => d.DepotId).ToHashSet();
                            updates.Enqueue((app, game, filteredDepots.Where(d => outdatedDepotIds.Contains(d.DepotId)).ToList(), Checked));
                            return;
                        }

                        loopToken.ThrowIfCancellationRequested();
                        statuses[app] = Checked(0);
                    }
                    catch (OperationCanceledException) when (loopToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (SteamConnectionException ex) when (ex.Failure != null)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        InspectionFailed(app, game, ex);
                    }
                });

                await Parallel.ForEachAsync(
                    updates,
                    loopOptions,
                    async (update, loopToken) =>
                {
                    var (app, game, depotsToDownload, _) = update;
                    try
                    {
                        long downloadSize = 0;
                        try
                        {
                            // Version 2 skipped the server list above, and a manifest download needs a server.
                            if (versionTwo)
                                await _cdnPool.PopulateAvailableServersAsync(loopToken);
                            await _appInfoHandler.AppDetailsLock.WaitAsync(loopToken);
                            Interlocked.Increment(ref _manifestPhases);
                            _appInfoHandler.AppDetailsLock.Release();
                            List<QueuedRequest> chunks;
                            List<DepotInfo> skippedDepots;
                            try
                            {
                                (chunks, skippedDepots) = await _depotHandler.BuildChunkDownloadQueueAsync(
                                    depotsToDownload,
                                    versionTwo ? IncrementalPrefillMode.DryRun : IncrementalPrefillMode.Full,
                                    versionTwo ? cacheGeneration : AppConfig.DefaultCacheGeneration,
                                    cancellationToken: loopToken);
                            }
                            finally { Interlocked.Decrement(ref _manifestPhases); }
                            // Version 2 reports only a proved size, and a depot it could not size leaves the size unproved.
                            downloadSize = versionTwo && skippedDepots.Any() ? 0 : chunks.Sum(e => e.CompressedLength);

                            // The depots stay listed as outdated, they just have no size to add, so say so rather than
                            // letting the total quietly come up short
                            if (skippedDepots.Any())
                            {
                                _ansiConsole.LogMarkupError($"Could not size {skippedDepots.Count} depots for {game.Name.EscapeMarkup()} ({game.AppId}), the download size is incomplete");
                            }
                        }
                        // Steam leaving one request of the sizing unanswered leaves this update unsized, and version 2
                        // reports an update it cannot size as 0, so the other apps of the check keep their answers.
                        // A lost sign-in is not caught here and still ends the check.
                        catch (SteamConnectionException ex) when (versionTwo && ex.Failure == SteamFailure.GameDetailsUnavailable)
                        {
                            _ansiConsole.LogMarkupError($"Could not size the update for {game.Name.EscapeMarkup()} ({game.AppId}), Steam did not answer");
                            LogUnsizedUpdate(game, ex);
                        }
                        // The sizing reads the baseline again, and version 1 for the first time.
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            LogUnsizedUpdate(game, ex);
                        }

                        loopToken.ThrowIfCancellationRequested();
                        statuses[app] = update.Checked(downloadSize);
                    }
                    catch (OperationCanceledException) when (loopToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (SteamConnectionException ex) when (ex.Failure != null)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        InspectionFailed(app, game, ex);
                    }
                });
            }
            catch (OperationCanceledException) when (reserveCancellation?.IsCancellationRequested == true
                && !cancellationToken.IsCancellationRequested)
            {
                deadlineReached = true;
            }

            return BuildResult();
        }

        // An update whose size cannot be worked out keeps its outcome, so only the log says why the size is missing.
        private static void LogUnsizedUpdate(AppInfo game, Exception ex) =>
            FileLogger.LogException($"Could not size the update for {game.Name.EscapeMarkup()}", ex);

        #endregion

        public async Task<List<AppInfo>> GetAllAvailableAppsAsync(
            CancellationToken cancellationToken = default)
        {
            var ownedGameIds = _steam3.LicenseManager.AllOwnedAppIds;

            // An app Steam listed as unavailable can be released while the account stays signed in, so it is asked for again.
            List<uint> hiddenAppIds = _appInfoHandler.LoadedAppInfos.Values
                .Where(e => e.ReleaseState == ReleaseState.Unavailable || e.ReleaseState == ReleaseState.Disabled)
                .Select(e => e.AppId)
                .ToList();
            // The list asks for every owned game, so nobody picked one of them.
            _appInfoHandler.StartLoad([]);
            await StartFreshLoadAsync(hiddenAppIds, cancellationToken);
            try
            {
                // Loading app metadata from steam, including related DLC apps
                await _appInfoHandler.RetrieveAppMetadataAsync(
                    ownedGameIds,
                    cancellationToken);
                var availableGames = await _appInfoHandler.GetAvailableGamesByIdAsync(
                    ownedGameIds,
                    cancellationToken);

                return availableGames;
            }
            finally { Interlocked.Decrement(ref _detailLoads); }
        }

        /// <summary>
        /// Counts a metadata load in _detailLoads, then fetches the apps from Steam again.  The refresh replaces each
        /// loaded app only once its DLC depots are merged, so a load running beside it keeps every game's DLC depots.
        /// The caller lowers _detailLoads when its lookup returns; a failed refresh lowers it here.
        /// </summary>
        private async Task StartFreshLoadAsync(List<uint> appIds, CancellationToken cancellationToken)
        {
            await _appInfoHandler.AppDetailsLock.WaitAsync(cancellationToken);
            Interlocked.Increment(ref _detailLoads);
            _appInfoHandler.AppDetailsLock.Release();
            try
            {
                await _appInfoHandler.RefreshAppsAsync(appIds, cancellationToken);
            }
            catch
            {
                Interlocked.Decrement(ref _detailLoads);
                throw;
            }
        }

        /// <summary>
        /// Deletes the manifest cache folder and the in-memory app metadata together.
        /// Returns null without deleting anything while app info is in use, a metadata load is between its
        /// requests, or a manifest phase uses the folder.
        /// </summary>
        public ClearCacheResult? ClearCache()
        {
            if (!_appInfoHandler.AppDetailsLock.Wait(0)) return null;
            try
            {
                if (Volatile.Read(ref _manifestPhases) > 0 || Volatile.Read(ref _detailLoads) > 0) return null;
                var result = SteamPrefillApi.ClearCache();
                if (result.Success) _appInfoHandler.ClearLoadedAppInfos();
                return result;
            }
            finally { _appInfoHandler.AppDetailsLock.Release(); }
        }

        private void PrintUnownedApps(List<uint> distinctAppIds)
        {
            // Write out any apps that can't be downloaded as a warning message, so users can know that they were skipped.
            // The run asked Steam for every selected app at its start, so an app missing here is one Steam does not know.
            List<AppInfo> unownedApps = distinctAppIds.Where(e => !_steam3.LicenseManager.AccountHasAppAccess(e))
                                                      .Select(e => _appInfoHandler.LoadedAppInfos.GetValueOrDefault(e))
                                                      .Where(e => e != null)
                                                      .ToList();
            _prefillSummaryResult.UnownedAppsSkipped = unownedApps.Count;

            if (unownedApps.Empty())
            {
                return;
            }

            var table = new Table { Border = TableBorder.MinimalHeavyHead };
            // Header
            table.AddColumn(new TableColumn(White("App")));

            // Rows
            foreach (var app in unownedApps.OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
            {
                table.AddRow($"[link=https://store.steampowered.com/app/{app.AppId}]🔗[/] {White(app.Name.EscapeMarkup())}");
            }

            _ansiConsole.MarkupLine("");
            _ansiConsole.MarkupLine(LightYellow($" Warning!  Found {Magenta(unownedApps.Count)} unowned apps!  They will be excluded from this prefill run..."));
            _ansiConsole.Write(table);
        }

    }
}
