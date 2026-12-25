using System.IO.Compression;
using System.Security.Cryptography;

namespace SteamPrefill.Handlers
{
    /// <summary>
    /// Responsible for retrieving application metadata from Steam
    /// </summary>
    public class AppInfoHandler
    {
        private readonly IAnsiConsole _ansiConsole;
        private readonly Steam3Session _steam3Session;
        private readonly LicenseManager _licenseManager;
        private readonly Func<List<uint>, Task<PICSTokensCallback>> _requestAccessTokensAsync;
        private readonly Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> _requestProductsAsync;
        private readonly Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> _requestHashesAsync;
        private readonly Func<CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>> _requestOwnedGamesAsync;
        private readonly HttpClient _detailsClient = new();

        // Shorter than the account chain's 45 second request timer (Steam3Session), so both the SteamKit2 job and the
        // caller wait end here before the chain's timer reports the session lost.
        internal static readonly TimeSpan MetadataRequestTimeout = TimeSpan.FromSeconds(40);

        // Counted from the last text that arrived, so a slow address goes on and a silent one is given up.
        private static readonly TimeSpan DetailsDownloadTimeout = TimeSpan.FromSeconds(15);

        // The last text downloaded for each app, still zipped, with its address, which holds the hash Steam named.  Every run,
        // estimate and cache check reads its apps again, and an app whose hash is unchanged is not downloaded again.
        private readonly ConcurrentDictionary<uint, (Uri Address, byte[] Zipped)> _downloadedDetails = new();

        /// <summary>
        /// The apps whose details the last load asked for and did not get, except those Steam calls unknown.  An app stays
        /// here until its new details are in <see cref="LoadedAppInfos"/>, which holds its older ones, or nothing, until then.
        /// </summary>
        internal ConcurrentDictionary<uint, byte> UnreadAppIds { get; } = new();

        /// <summary>
        /// A dictionary of all app metadata currently retrieved from Steam
        /// </summary>
        internal ConcurrentDictionary<uint, AppInfo> LoadedAppInfos { get; } = new ConcurrentDictionary<uint, AppInfo>();

        /// <summary>
        /// Guards every read and write of an <see cref="AppInfo.Depots"/> list, which is a plain list the DLC merge
        /// rewrites, plus clearing <see cref="LoadedAppInfos"/> and the counts <c>SteamManager</c> checks before a clear.
        /// Adds, removes and lookups in <see cref="LoadedAppInfos"/> take no lock, as the dictionary is concurrent.
        /// A holder never awaits a Steam request, a manifest download or a chunk download, because a cache check
        /// sends its own metadata requests and would wait for the holder's whole fetch.  Take <c>SteamManager</c>'s
        /// preparation lock first when both are needed, and never wait on it while holding this one.
        /// </summary>
        internal SemaphoreSlim AppDetailsLock { get; } = new(1, 1);

        public AppInfoHandler(IAnsiConsole ansiConsole, Steam3Session steam3Session, LicenseManager licenseManager)
            : this(ansiConsole,
                   steam3Session,
                   licenseManager,
                   appIds =>
                   {
                       AsyncJob<PICSTokensCallback> job = steam3Session.SteamAppsApi.PICSGetAccessTokens(appIds, new List<uint>());
                       Task<PICSTokensCallback> task = job.ToTask();
                       LimitJobTimeout(job, task);
                       return task;
                   })
        {
        }

        internal AppInfoHandler(
            IAnsiConsole ansiConsole,
            Steam3Session steam3Session,
            LicenseManager licenseManager,
            Func<List<uint>, Task<PICSTokensCallback>> requestAccessTokensAsync,
            Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> requestProductsAsync = null,
            Func<CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>> requestOwnedGamesAsync = null)
        {
            _ansiConsole = ansiConsole;
            _steam3Session = steam3Session;
            _licenseManager = licenseManager;
            _requestAccessTokensAsync = requestAccessTokensAsync;
            _requestProductsAsync = requestProductsAsync ?? (requests => AskSteamAsync(requests, hashesOnly: false));
            _requestHashesAsync = requestProductsAsync ?? (requests => AskSteamAsync(requests, hashesOnly: true));
            _requestOwnedGamesAsync = requestOwnedGamesAsync ?? (request =>
            {
                AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>> job =
                    steam3Session.unifiedPlayerService.GetOwnedGames(request);
                Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>> task = job.ToTask();
                LimitJobTimeout(job, task);
                return task;
            });

            Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet> AskSteamAsync(List<PICSRequest> requests, bool hashesOnly)
            {
                AsyncJobMultiple<PICSProductInfoCallback> job = steam3Session.SteamAppsApi.PICSGetProductInfo(requests, new List<PICSRequest>(), metaDataOnly: hashesOnly);
                Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet> task = job.ToTask();
                LimitJobTimeout(job, task);
                return task;
            }
        }

        // Sets the SteamKit2 job timeout to MetadataRequestTimeout, then forces it to TimeSpan.MinValue once that
        // time passes and every second until the task ends, because SteamKit2 adds 10 s per part or heartbeat
        // without a lock and a single write can be overwritten.  Hanging this on the job keeps a canceled caller
        // from leaving a silent job running past the account chain's 45 s timer.
        internal static void LimitJobTimeout(AsyncJob job, Task task)
        {
            job.Timeout = MetadataRequestTimeout;
            if (task.IsCompleted)
            {
                return;
            }
            var timer = new Timer(static state =>
            {
                ((AsyncJob)state).Timeout = TimeSpan.MinValue;
            }, job, MetadataRequestTimeout, TimeSpan.FromSeconds(1));
            _ = task.ContinueWith(static (completed, state) =>
            {
                _ = completed.Exception;
                ((Timer)state).Dispose();
            }, timer, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        /// <summary>
        /// Clears all cached app metadata, forcing it to be re-fetched from Steam on next request
        /// </summary>
        public void ClearLoadedAppInfos()
        {
            LoadedAppInfos.Clear();
            _downloadedDetails.Clear();
            _ansiConsole.LogMarkupVerbose("Cleared app metadata cache");
        }

        /// <summary>
        /// Removes specific app IDs from the cache, forcing them to be re-fetched from Steam.
        /// Use this to ensure fresh metadata for specific apps without clearing the entire cache.
        /// </summary>
        public void InvalidateApps(List<uint> appIds)
        {
            foreach (var appId in appIds)
            {
                LoadedAppInfos.TryRemove(appId, out _);
            }
            _ansiConsole.LogMarkupVerbose($"Invalidated cache for {Magenta(appIds.Count)} apps");
        }

        #region Loading Metadata

        /// <summary>
        /// Gets the latest app metadata from steam, for the specified apps, as well as their related DLC apps.
        /// </summary>
        public virtual async Task RetrieveAppMetadataAsync(
            List<uint> appIds,
            CancellationToken cancellationToken = default)
        {
            await _ansiConsole.StatusSpinner().StartAsync("Retrieving latest App metadata...", async _ =>
            {
                await BulkLoadAppInfoAsync(appIds, cancellationToken);
                // Once we have loaded all the apps we'll know what DLC is owned, so we can then load DLC metadata
                await FetchDlcAppInfoAsync(cancellationToken);
            });
        }

        /// <summary>
        /// Fetches the apps from Steam again, with their DLC and the apps their linked depots come from, and puts each
        /// in <see cref="LoadedAppInfos"/> only once it holds its DLC depots, replacing the copy loaded earlier.  A load
        /// running beside this one therefore reads either that earlier copy or the fresh one, and never a game without
        /// its DLC depots.
        /// </summary>
        public virtual async Task RefreshAppsAsync(List<uint> appIds, CancellationToken cancellationToken)
        {
            var fresh = new Dictionary<uint, AppInfo>();
            var asked = new HashSet<uint>();
            List<uint> toLoad = appIds.Where(e => _licenseManager.AccountHasAppAccess(e)).ToList();
            while (toLoad.Any())
            {
                asked.UnionWith(toLoad);
                foreach (KeyValuePair<uint, AppInfo> entry in await BulkLoadAppInfoAsync(toLoad, cancellationToken, refresh: true))
                {
                    fresh[entry.Key] = entry.Value;
                }

                // A DLC depot, and a linked depot, which has no manifest of its own, take their manifest from another app.
                toLoad = fresh.Values.SelectMany(e => e.DlcAppIds.Concat(e.Depots.Where(depot => depot.ManifestId == null)
                                                                                 .Select(depot => depot.DepotFromApp.Value)))
                                     .Where(e => !asked.Contains(e))
                                     .Distinct()
                                     .ToList();
            }

            await AppDetailsLock.WaitAsync(cancellationToken);
            try
            {
                foreach (AppInfo app in fresh.Values.Where(e => e.Type == AppType.Game))
                {
                    MergeDlcDepots(app, fresh, cancellationToken);
                }
            }
            finally { AppDetailsLock.Release(); }

            foreach (var app in fresh.Values)
            {
                LoadedAppInfos[app.AppId] = app;
                UnreadAppIds.TryRemove(app.AppId, out _);
            }
        }

        /// <returns>The apps Steam answered for.  With refresh set, every requested app is fetched, also one already
        /// loaded or not owned, and the answers are returned without being stored.</returns>
        private async Task<Dictionary<uint, AppInfo>> BulkLoadAppInfoAsync(List<uint> appIds, CancellationToken cancellationToken, bool refresh = false)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var initialAppIdLoadTimer = Stopwatch.StartNew();

            List<uint> filteredAppIds = appIds.Where(e => refresh || (!LoadedAppInfos.ContainsKey(e) && _licenseManager.AccountHasAppAccess(e)))
                                                .Distinct()
                                                .ToList();

            var answered = new Dictionary<uint, AppInfo>();
            // Steam answers for this many apps at once, so all but the largest libraries load in one batch.
            foreach (uint[] batch in filteredAppIds.Chunk(1_500))
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach (KeyValuePair<uint, AppInfo> entry in await AppInfoRequestAsync(batch.ToList(), cancellationToken, store: !refresh))
                {
                    answered[entry.Key] = entry.Value;
                }
            }

            _ansiConsole.LogMarkupVerbose($"Loaded metadata for {Magenta(answered.Count)} of {Magenta(filteredAppIds.Count)} apps", initialAppIdLoadTimer);
            return answered;
        }

        /// <summary>
        /// Retrieves the latest AppInfo for multiple apps at the same time.  One large request containing multiple apps is significantly faster
        /// than multiple individual requests, as it seems that there is a minimum threshold for how quickly steam will return results.
        /// </summary>
        /// <param name="appIdsToLoad">The list of App Ids to retrieve info for</param>
        /// <param name="store">False returns the answers without putting them in <see cref="LoadedAppInfos"/>.</param>
        /// <returns>The apps Steam answered for, as stored when store is set, so a caller can read them after another caller's InvalidateApps.</returns>
        private async Task<Dictionary<uint, AppInfo>> AppInfoRequestAsync(
            List<uint> appIdsToLoad,
            CancellationToken cancellationToken,
            bool store = true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var stored = new Dictionary<uint, AppInfo>();
            if (appIdsToLoad.Empty())
            {
                return stored;
            }

            // A dropped Steam connection leaves these PICS jobs pending forever, so each is bounded the
            // same way the manifest request code is.  One catch covers them all, because the downloads
            // between them end on their own, and the framework's own timeout text does not say what failed.
            List<PicsProductInfo> known;
            HashSet<uint> unknownAppIds;
            var details = new ConcurrentDictionary<uint, KeyValue>();
            int downloaded;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _steam3Session.AuthLostToken);
            var stage = "access-tokens";
            try
            {
                // Some apps will require an additional "access token" in order to retrieve their app metadata
                PICSTokensCallback accessTokensResponse = await _steam3Session.SendTimedAsync(() => _requestAccessTokensAsync(appIdsToLoad), MetadataRequestTimeout, linked.Token);
                var appTokens = accessTokensResponse.AppTokens;

                // Build out the requests
                var requests = new List<PICSRequest>();
                foreach (var appId in appIdsToLoad)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var request = new PICSRequest(appId);
                    if (appTokens.ContainsKey(appId))
                    {
                        request.AccessToken = appTokens[appId];
                    }
                    requests.Add(request);
                }

                // Steam sends an account the full details of only a few hundred apps in a short time and leaves the others
                // empty without an error.  The hashes do not count toward that, and its web address serves the details under
                // them.  They are asked for with the tokens, so each hash is that of the details this account may read.
                stage = "product-details";
                IReadOnlyCollection<PICSProductInfoCallback> hashes = await RequestAsync(_requestHashesAsync, requests);
                known = hashes.SelectMany(e => e.Apps.Values).ToList();
                unknownAppIds = hashes.SelectMany(e => e.UnknownApps).ToHashSet();
                await DownloadDetailsAsync(known.Where(e => e.HttpUri != null), details, linked.Token);
                downloaded = details.Count;

                // The address does not hold every app, so the few left are asked for in full.
                List<PICSRequest> remaining = requests.Where(e => known.Any(app => app.ID == e.ID) && !details.ContainsKey(e.ID)).ToList();
                if (remaining.Any())
                {
                    await RequestAsync(_requestProductsAsync, remaining);
                }
            }
            catch (Exception e) when (e is AsyncJobFailedException or TimeoutException ||
                                      e is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var failure = new SteamConnectionException(_steam3Session.IsAuthenticated
                    ? SteamFailure.GameDetailsUnavailable : SteamFailure.AuthLost, e)
                {
                    Stage = stage,
                    AppIds = appIdsToLoad.ToArray(),
                    LoginId = _steam3Session.LoginId,
                    SteamResult = _steam3Session.LogoffResult
                };
                FileLogger.LogException(failure.GetContext(), failure);
                throw failure;
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (!_steam3Session.IsAuthenticated) throw new SteamConnectionException(SteamFailure.AuthLost);

            foreach ((uint appId, KeyValue text) in details)
            {
                cancellationToken.ThrowIfCancellationRequested();
                _steam3Session.WhileAuthenticated(
                    () => stored[appId] = store
                        ? LoadedAppInfos.GetOrAdd(appId, new AppInfo(_steam3Session, appId, text))
                        : new AppInfo(_steam3Session, appId, text),
                    cancellationToken);

                text.WriteSteamMetadataToDisk($@"{AppConfig.DebugOutputDir}\AppInfo\AppInfo_{appId}.txt");
            }
            List<uint> unread = appIdsToLoad.Where(e => !details.ContainsKey(e) && !unknownAppIds.Contains(e)).ToList();
            foreach (uint appId in unread)
            {
                UnreadAppIds[appId] = 0;
            }
            // Answers that are not stored leave the older copy loaded, so the caller unmarks those apps when it replaces it.
            foreach (uint appId in store ? appIdsToLoad.Except(unread) : unknownAppIds)
            {
                UnreadAppIds.TryRemove(appId, out _);
            }
            _ansiConsole.LogMarkupVerbose($"App details: {appIdsToLoad.Count} asked for, {downloaded} read by hash, {details.Count - downloaded} sent in full, "
                                          + $"{unread.Count} without details, {unknownAppIds.Count} unknown to Steam, {known.Count(e => e.MissingToken)} refused a token");
            return stored;

            async Task<IReadOnlyCollection<PICSProductInfoCallback>> RequestAsync(Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> request, List<PICSRequest> asked)
            {
                AsyncJobMultiple<PICSProductInfoCallback>.ResultSet resultSet = await _steam3Session.SendTimedAsync(() => request(asked), MetadataRequestTimeout, linked.Token);
                if (!resultSet.Complete)
                {
                    throw new TimeoutException("Steam returned an incomplete app details answer.");
                }
                foreach (PicsProductInfo app in resultSet.Results.SelectMany(e => e.Apps.Values).Where(e => e.KeyValues.Children.Any()))
                {
                    details[app.ID] = app.KeyValues;
                }
                return resultSet.Results;
            }
        }

        /// <summary>
        /// Downloads the details of each app from the address its hash names and adds them to <paramref name="details"/>.
        /// An app the address does not serve is left out.
        /// </summary>
        private async Task DownloadDetailsAsync(IEnumerable<PicsProductInfo> apps, ConcurrentDictionary<uint, KeyValue> details, CancellationToken cancellationToken)
        {
            using CancellationTokenSource quiet = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            quiet.CancelAfter(DetailsDownloadTimeout);
            Exception failure = null;
            try
            {
                await Parallel.ForEachAsync(apps, new ParallelOptions { MaxDegreeOfParallelism = 32, CancellationToken = quiet.Token }, async (app, token) =>
                {
                    try
                    {
                        details[app.ID] = await DownloadAppDetailsAsync(app, token);
                        quiet.CancelAfter(DetailsDownloadTimeout);
                    }
                    catch (Exception e) when (e is InvalidDataException or HttpRequestException)
                    {
                        failure = e;
                    }
                });
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _ansiConsole.LogMarkupVerbose($"No app details arrived for {DetailsDownloadTimeout.TotalSeconds:0} seconds, so the rest is asked for in full");
            }
            // One line for each load, because a blocked address fails every app of the library.
            if (failure != null) FileLogger.LogExceptionNoStackTrace("Some app details were not downloaded, the last one", failure);
        }

        [SuppressMessage("Security", "CA5350", Justification = "Steam names the details by their SHA-1.")]
        private async Task<KeyValue> DownloadAppDetailsAsync(PicsProductInfo app, CancellationToken cancellationToken)
        {
            // Steam names the address with http.  With https a cache on the network neither stores nor logs the file.
            byte[] zipped = _downloadedDetails.TryGetValue(app.ID, out (Uri Address, byte[] Zipped) kept) && kept.Address == app.HttpUri
                ? kept.Zipped
                : await _detailsClient.GetByteArrayAsync(new UriBuilder(app.HttpUri) { Scheme = Uri.UriSchemeHttps, Port = -1 }.Uri, cancellationToken);

            using var unzipped = new MemoryStream();
            using (var gzip = new GZipStream(new MemoryStream(zipped), CompressionMode.Decompress))
            {
                await gzip.CopyToAsync(unzipped, cancellationToken);
            }
            // The file ends with a zero byte that the hash leaves out.
            byte[] file = unzipped.ToArray();
            byte[] text = file[..(Array.FindLastIndex(file, e => e != 0) + 1)];
            if (!SHA1.HashData(text).SequenceEqual(app.SHAHash))
            {
                throw new InvalidDataException("The file does not match the hash Steam named.");
            }
            _downloadedDetails[app.ID] = (app.HttpUri, zipped);

            var details = new KeyValue();
            details.ReadAsText(new MemoryStream(text));
            return details;
        }

        /// <summary>
        /// True when the load that returned the app did not get its details or those of one of its DLC, or when an app that
        /// lends it an owned depot has none, so a download, size or cache answer built on them would leave files out.
        /// </summary>
        internal bool HasUnreadDetails(AppInfo app, List<DepotInfo> depots) =>
            app.IsInvalidApp || app.HasUnreadDlc
            || depots.Any(e => UnreadAppIds.ContainsKey(e.ManifestRequestAppId)
                               && (e.ManifestId == null || !LoadedAppInfos.ContainsKey(e.ManifestRequestAppId))
                               && _licenseManager.AccountHasDepotAccess(e.DepotId) && _licenseManager.AccountHasAppAccess(e.LicenseAppId));

        /// <summary>
        /// The app's depots, and whether some of them are missing or old because details are unread.  Both are read under one
        /// lock, as another load can add the depots of a missing DLC at any moment.  An app the account does not own does not
        /// count yet, because the depot filter asks for it itself, so the caller checks <see cref="HasUnreadDetails"/> again after it.
        /// </summary>
        internal async Task<(List<DepotInfo> Depots, bool Unread)> ReadDepotsAsync(AppInfo app, CancellationToken cancellationToken)
        {
            await AppDetailsLock.WaitAsync(cancellationToken);
            try
            {
                List<DepotInfo> depots = app.Depots.ToList();
                return (depots, HasUnreadDetails(app, depots.Where(e => _licenseManager.AccountHasAppAccess(e.ManifestRequestAppId)).ToList()));
            }
            finally { AppDetailsLock.Release(); }
        }

        /// <summary>
        /// Steam stores all DLCs for a game as separate "apps", so they must be loaded after the game's AppInfo has been retrieved,
        /// and the list of DLC AppIds are known.
        ///
        /// Once the DLC apps are loaded, the final combined depot list (both the app + dlc apps) will be built.
        /// </summary>
        internal async Task FetchDlcAppInfoAsync(CancellationToken cancellationToken)
        {
            List<uint> idsToLoad;
            await AppDetailsLock.WaitAsync(cancellationToken);
            try
            {
                var dlcAppIds = LoadedAppInfos.Values.SelectMany(e => e.DlcAppIds).ToList();
                var manifestAppIds = LoadedAppInfos.Values.Where(e => e.Type == AppType.Game)
                                                   .SelectMany(e => e.Depots)
                                                   .Select(e => e.ManifestRequestAppId)
                                                   .ToList();
                idsToLoad = manifestAppIds.Union(dlcAppIds).ToList();
            }
            finally { AppDetailsLock.Release(); }

            // Sent outside the lock, so another caller's metadata requests take turns with these on the chain.
            Dictionary<uint, AppInfo> loaded = await BulkLoadAppInfoAsync(idsToLoad, cancellationToken);

            // Builds out the list of all depots for each game, including depots from all related DLCs
            // DLCs are stored as separate "apps", so their info comes back separately.
            await AppDetailsLock.WaitAsync(cancellationToken);
            try
            {
                foreach (var app in LoadedAppInfos.Values.Where(e => e.Type == AppType.Game))
                {
                    MergeDlcDepots(app, loaded, cancellationToken);
                }
            }
            finally { AppDetailsLock.Release(); }
        }

        /// <summary>
        /// Adds the depots of the game's DLC apps to the game's own depot list.  The caller holds AppDetailsLock, and
        /// passes the apps its bulk load returned as loaded.  A DLC Steam left out of that answer is skipped, unless an
        /// earlier load stored it.  An unread DLC is skipped also when an older copy of it is loaded.
        /// </summary>
        private void MergeDlcDepots(AppInfo app, Dictionary<uint, AppInfo> loaded, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            List<uint> unread = app.DlcAppIds.Where(e => UnreadAppIds.ContainsKey(e) && !loaded.ContainsKey(e)).ToList();
            app.HasUnreadDlc = unread.Any();
            foreach (uint dlcAppId in app.DlcAppIds.Except(unread))
            {
                AppInfo dlcApp = loaded.TryGetValue(dlcAppId, out AppInfo found) ? found : FindLoadedApp(dlcAppId);
                if (dlcApp == null)
                {
                    continue;
                }
                foreach (var depot in dlcApp.Depots)
                {
                    // The game already lists this depot itself, so there is no parent app to re-point it at.  Leaving
                    // DlcAppId unset keeps the license check on the base game, which is the package that actually grants
                    // a depot the game's own record contains.  Ownership of the depot itself is still checked first, in
                    // DepotHandler.FilterDepotsToDownloadAsync, so an unowned depot never reaches a download.
                    if (app.Depots.Any(e => e.DepotId == depot.DepotId))
                    {
                        continue;
                    }

                    var attached = new DepotInfo(depot);
                    attached.AttachToParentApp(app.AppId, dlcAppId);
                    app.Depots.Add(attached);
                }
            }

            var distinctDepots = app.Depots.DistinctBy(e => e.DepotId).ToList();
            app.Depots.Clear();
            app.Depots.AddRange(distinctDepots);
        }

        #endregion

        /// <summary>
        /// Will return an AppInfo for the specified AppId, that contains various metadata about the app.
        /// If the information for the specified app hasn't already been retrieved, then a request to the Steam network will be made.
        /// </summary>
        public virtual async Task<AppInfo> GetAppInfoAsync(
            uint appId,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // One read, because another caller's InvalidateApps can remove the app between a check and an index.
            if (LoadedAppInfos.TryGetValue(appId, out var loaded))
            {
                return loaded;
            }

            // A load that got no details for the app has asked for it already, and one request for each depot would
            // spend what Steam still sends.
            if (UnreadAppIds.ContainsKey(appId) && _licenseManager.AccountHasAppAccess(appId))
            {
                throw new UnknownAppException(appId);
            }

            // Read from the request's own answer, as another caller's InvalidateApps can remove the app once it is
            // stored.  An app Steam left out of its answer fails here after the one request.
            Dictionary<uint, AppInfo> fetched = await AppInfoRequestAsync(new List<uint> { appId }, cancellationToken);
            return fetched.TryGetValue(appId, out AppInfo app) ? app : throw new UnknownAppException(appId);
        }

        /// <summary>
        /// The same lookup for a caller that goes on without an app Steam does not know: logs the app and returns null.
        /// </summary>
        internal async Task<AppInfo> FindAppAsync(uint appId, CancellationToken cancellationToken)
        {
            try
            {
                return await GetAppInfoAsync(appId, cancellationToken);
            }
            catch (UnknownAppException e)
            {
                _ansiConsole.LogMarkupLine(LightYellow($"{e.Message}  Skipping app..."));
                return null;
            }
        }

        /// <summary>
        /// The lookup for an app the caller's own load already asked Steam for.  An app missing here is one Steam left
        /// out of that answer, so this logs it and returns null instead of asking again.
        /// </summary>
        private AppInfo FindLoadedApp(uint appId)
        {
            if (LoadedAppInfos.TryGetValue(appId, out AppInfo app))
            {
                return app;
            }
            _ansiConsole.LogMarkupLine(LightYellow($"No details are loaded for app {appId}.  Skipping app..."));
            return null;
        }

        /// <summary>
        /// Gets a list of games owned by the user, and filters them down to just the ones that have recent playtime in the last 2 weeks.
        /// </summary>
        public async Task<List<CPlayer_GetOwnedGames_Response.Game>> GetRecentlyPlayedGamesAsync(
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var request = new CPlayer_GetOwnedGames_Request
            {
                steamid = _steam3Session._steamId,
                include_appinfo = true,
                include_free_sub = true,
                include_played_free_games = true,
                skip_unvetted_apps = false
            };
            SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response> response;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _steam3Session.AuthLostToken);
            try
            {
                response = await _steam3Session.SendTimedAsync(() => _requestOwnedGamesAsync(request), MetadataRequestTimeout, linked.Token);
            }
            catch (Exception e) when (e is AsyncJobFailedException or TimeoutException ||
                                      e is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var failure = new SteamConnectionException(_steam3Session.IsAuthenticated
                    ? SteamFailure.GameDetailsUnavailable : SteamFailure.AuthLost, e)
                {
                    Stage = "owned-games",
                    LoginId = _steam3Session.LoginId,
                    SteamResult = _steam3Session.LogoffResult
                };
                FileLogger.LogException(failure.GetContext(), failure);
                throw failure;
            }

            // For an account without games Steam sends a count of 0, so an answer with neither a game nor that count is no
            // answer.
            if (response.Result != EResult.OK
                || (response.Body.games.Count == 0 && !(response.Body.ShouldSerializegame_count() && response.Body.game_count == 0)))
            {
                var refusal = new SteamConnectionException(SteamFailure.GameDetailsUnavailable)
                {
                    Stage = "owned-games",
                    LoginId = _steam3Session.LoginId,
                    SteamResult = response.Result
                };
                FileLogger.LogException(refusal.GetContext(), refusal);
                throw refusal;
            }

            return response.Body.games.Where(e => e.playtime_2weeks > 0).ToList();
        }


        //TODO is this necessary because --all includes things that shouldn't be downloaded?
        /// <summary>
        /// Gets a list of available games, filtering out any unavailable ones.
        /// The caller has just loaded the apps with <see cref="RetrieveAppMetadataAsync"/>, which asks for every owned one.
        /// </summary>
        public virtual async Task<List<AppInfo>> GetAvailableGamesByIdAsync(
            List<uint> appIds,
            CancellationToken cancellationToken = default)
        {
            //TODO maybe a call to retreive app metadata async here so that you don't need to remember to do it manually
            // The apps of others are asked for together, because each request waits for a silent details address by itself.
            await AppInfoRequestAsync(appIds.Where(e => !LoadedAppInfos.ContainsKey(e) && !_licenseManager.AccountHasAppAccess(e)).ToList(), cancellationToken);

            var appInfos = new List<AppInfo>();
            var unread = new HashSet<uint>();
            HashSet<uint> dlcAppIds = LoadedAppInfos.Values.SelectMany(e => e.DlcAppIds).ToHashSet();
            foreach (uint appId in appIds)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Read once and before the app, because another load can store the app at any moment.
                if (UnreadAppIds.ContainsKey(appId))
                {
                    unread.Add(appId);
                }
                AppInfo app = FindLoadedApp(appId);
                // An app without details stays in the answer without a name, so a short list never passes for the whole
                // library and a run ends that app as failed.  A DLC is left out, because its game stands for it.
                if (app == null && unread.Contains(appId) && !dlcAppIds.Contains(appId))
                {
                    app = new AppInfo(_steam3Session, appId, new KeyValue());
                }
                if (app != null)
                {
                    appInfos.Add(app);
                }
            }

            ILookup<string, AppInfo> byReason = appInfos.ToLookup(e => LeftOutReason(e, unread));
            foreach (IGrouping<string, AppInfo> leftOut in byReason.Where(e => e.Key != null))
            {
                _ansiConsole.LogMarkupVerbose($"Not listed as games, {leftOut.Key}: {string.Join(", ", leftOut.Select(e => e.AppId))}");
            }
            // An older copy of an app this load did not get keeps only its name, so no run downloads the old version.
            return byReason[null].Select(e => unread.Contains(e.AppId) ? new AppInfo(_steam3Session, e.AppId, new KeyValue()) { Name = e.Name } : e)
                                 .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                                 .ToList();
        }

        /// <returns>Why the app is not listed as a game, or null when it is listed.</returns>
        private string LeftOutReason(AppInfo app, HashSet<uint> unread)
        {
            if (!_licenseManager.AccountHasAppAccess(app.AppId)) return "not owned";
            // We'll filter out some specific non-game appids which would otherwise be included.
            if (Enum.IsDefined((ExcludedAppId)app.AppId)) return "excluded app";
            if (app.IsInvalidApp) return unread.Contains(app.AppId) ? null : "no type";
            if (app.Type != AppType.Game && app.Type != AppType.Beta) return $"type {app.Type}";
            if (app.ReleaseState == ReleaseState.Unavailable || app.ReleaseState == ReleaseState.Disabled) return $"release state {app.ReleaseState}";
            return app.Categories.Contains(Category.Mods) || app.Categories.Contains(Category.ModsHL2) ? "mod" : null;
        }
    }
}
