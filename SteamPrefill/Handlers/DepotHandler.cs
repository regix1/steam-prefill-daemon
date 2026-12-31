using System.Runtime.CompilerServices;

namespace SteamPrefill.Handlers
{
    public sealed class DepotHandler
    {
        private readonly Steam3Session _steam3Session;
        private readonly AppInfoHandler _appInfoHandler;
        private readonly ManifestHandler _manifestHandler;

        /// <summary>
        /// KeyValue store of DepotId/ManifestId, that keeps a history of which manifest version(s) have been downloaded for each depot id.
        /// If a manifest version is found for a specific depot, than that depot can be considered as previously downloaded.
        /// </summary>
        private Dictionary<uint, HashSet<ulong>> _downloadedDepots = new();
        // False until the file's entries are in _downloadedDepots, which can hold entries of the manager before that.
        private bool _listRead;
        // Holds each run that has already named the unreadable or damaged list in its log, and this handler for a check
        // outside a run.
        private readonly ConditionalWeakTable<object, object> _listFailureLogged = new();
        private readonly object _commit = new();
        private readonly string _successPath;
        private readonly Action<string, string> _replace;
        private readonly IncrementalBaselineStore _baselineStore;
        private readonly ConcurrentDictionary<(uint DepotId, ulong ManifestId), Manifest> _pendingBaselines = new();
        private readonly IAnsiConsole _ansiConsole;

        public DepotHandler(IAnsiConsole ansiConsole, Steam3Session steam3Session, AppInfoHandler appInfoHandler, CdnPool cdnPool)
            : this(steam3Session, appInfoHandler, new ManifestHandler(ansiConsole, cdnPool, steam3Session), ansiConsole: ansiConsole)
        {
        }

        internal DepotHandler(Steam3Session steam3Session, AppInfoHandler appInfoHandler, ManifestHandler manifestHandler,
            string successPath = null, Action<string, string> replace = null,
            IncrementalBaselineStore baselineStore = null, IAnsiConsole ansiConsole = null)
        {
            _ansiConsole = ansiConsole;
            _steam3Session = steam3Session;
            _appInfoHandler = appInfoHandler;
            _manifestHandler = manifestHandler;
            _successPath = successPath ?? AppConfig.SuccessfullyDownloadedDepotsPath;
            _replace = replace ?? ((source, destination) => File.Move(source, destination, true));
            _baselineStore = baselineStore ?? new IncrementalBaselineStore();
        }

        // Adds the file's entries to those the manager sent, once the file can be read. Until then a check goes on without
        // them, and only a finished game fails, because its list would be saved over the one that could not be read.
        // Called under _commit.
        private Dictionary<uint, HashSet<ulong>> ReadDownloadedDepots(bool throwWhenRefused = false)
        {
            if (_listRead) return _downloadedDepots;
            try
            {
                foreach ((uint depotId, HashSet<ulong> manifestIds) in Read())
                {
                    if (!_downloadedDepots.TryAdd(depotId, manifestIds)) _downloadedDepots[depotId].UnionWith(manifestIds);
                }
                _listRead = true;
            }
            catch (Exception ex) when (!throwWhenRefused && ex is (IOException or UnauthorizedAccessException))
            {
                LogListFailure($"Failed to read the list of downloaded games: {ex.Message.EscapeMarkup()}");
            }
            return _downloadedDepots;
        }

        private void LogListFailure(string message)
        {
            object reader = (object)PrefillRun.Current.Value ?? this;
            if (_listFailureLogged.TryAdd(reader, reader)) _ansiConsole?.LogMarkupLine(message);
        }

        // Only a missing file means that nothing was downloaded. Any other error of the read is thrown, because an empty
        // list would be saved over the one that could not be read.
        private Dictionary<uint, HashSet<ulong>> Read()
        {
            string fileContents;
            try
            {
                fileContents = File.ReadAllText(_successPath);
            }
            catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
            {
                return new Dictionary<uint, HashSet<ulong>>();
            }

            Dictionary<uint, HashSet<ulong>> downloaded = null;
            try
            {
                downloaded = JsonSerializer.Deserialize(fileContents, SerializationContext.Default.DictionaryUInt32HashSetUInt64);
            }
            catch (JsonException)
            {
                // Logged below, like a file that holds only "null".
            }
            if (downloaded != null) return downloaded;
            LogListFailure($"The list of downloaded games is damaged and counts as empty: {_successPath.EscapeMarkup()}");
            return new Dictionary<uint, HashSet<ulong>>();
        }

        internal bool MarkDownloadAsSuccessful(List<DepotInfo> depots, RunProgress progress, RunItemSnapshot item,
            string cacheGeneration)
        {
            lock (_commit)
            {
                Dictionary<uint, HashSet<ulong>> merged = ReadDownloadedDepots(throwWhenRefused: true)
                    .ToDictionary(pair => pair.Key, pair => new HashSet<ulong>(pair.Value));
                foreach (var depot in depots)
                {
                    var depotId = depot.DepotId;

                    // Initialize the entry for the specified depot
                    if (!merged.ContainsKey(depotId))
                    {
                        merged.Add(depotId, new HashSet<ulong>());
                    }

                    var downloadedManifests = merged[depotId];
                    downloadedManifests.Add(depot.ManifestId.Value);
                }
                var temporary = _successPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        JsonSerializer.Serialize(stream, merged, SerializationContext.Default.DictionaryUInt32HashSetUInt64);
                        stream.Flush(true);
                    }
                    Action commit = () =>
                    {
                        var manifests = depots
                            .Select(depot => _pendingBaselines.GetValueOrDefault((depot.DepotId, depot.ManifestId.Value)))
                            .Where(manifest => manifest != null)
                            .ToList();
                        if (manifests.Count > 0 && manifests.Count != depots.Count)
                            throw new InvalidOperationException("Cannot commit an incremental baseline before every depot manifest has been prepared.");
                        if (manifests.Count > 0) _baselineStore.Commit(manifests, cacheGeneration);
                        _replace(temporary, _successPath);
                        _downloadedDepots = merged;
                        foreach (var depot in depots)
                            _pendingBaselines.TryRemove((depot.DepotId, depot.ManifestId.Value), out _);
                    };
                    if (progress != null) return progress.TryCommitItem(item, commit);
                    commit();
                    return true;
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
            }
        }

        /// <summary>
        /// An depot will be considered up to date if it's current version (manifest) has been previously downloaded.
        /// Thus, an app will be considered up to date if all of it's depots latest manifests have been previously downloaded.
        /// </summary>
        public bool AppIsUpToDate(List<DepotInfo> depots, IReadOnlyCollection<string> cachedDepots = null)
        {
            if (depots.Count == 0 || depots.Any(depot => !depot.ManifestId.HasValue || depot.ManifestId.Value == 0))
                return false;

            // A supplied manager snapshot replaces historical hints for this run without changing
            // another run's snapshot or the standalone client's completed-download history.
            if (cachedDepots != null)
                return depots.All(depot => cachedDepots.Contains($"{depot.DepotId}:{depot.ManifestId}"));
            lock (_commit) return depots.All(e => ManifestIsInSuccessfulHistory(e.DepotId, e.ManifestId.Value));
        }

        /// <summary>
        /// Populates the internal cache with externally provided cached depot manifest data.
        /// This allows the daemon to know which games are already cached without having downloaded them in this session.
        /// Used by lancache-manager to restore cache state after daemon restart.
        /// </summary>
        /// <param name="cachedDepots">List of cached depot info with depot ID and manifest ID</param>
        public void SetCachedManifests(IEnumerable<(uint DepotId, ulong ManifestId)> cachedDepots)
        {
            lock (_commit)
            {
                Dictionary<uint, HashSet<ulong>> downloaded = ReadDownloadedDepots();
                foreach (var (depotId, manifestId) in cachedDepots)
                {
                    if (!downloaded.ContainsKey(depotId))
                    {
                        downloaded.Add(depotId, new HashSet<ulong>());
                    }
                    downloaded[depotId].Add(manifestId);
                }
            }
        }

        /// <summary>
        /// Clears all cached manifests from the internal cache.
        /// This forces all games to be re-evaluated on the next prefill.
        /// Used by lancache-manager when clearing the prefill cache database.
        /// </summary>
        /// <returns>The number of depots that were cleared</returns>
        public int ClearCachedManifests()
        {
            lock (_commit)
            {
                int count = ReadDownloadedDepots().Count;

                // Also clear the persisted file if it exists
                if (File.Exists(_successPath))
                {
                    File.Delete(_successPath);
                }
                _downloadedDepots.Clear();
                _pendingBaselines.Clear();
                _baselineStore.Clear();
                return count;
            }
        }

        /// <summary>
        /// Filters depots based on the language/operating system/cpu architecture specified in the DownloadArguments
        /// </summary>
        /// <returns>The depots to download, and those that would be among them if Steam had sent the details of the app that
        /// lends them.  A depot of an app Steam does not know is skipped only when no other depot is left, because the
        /// size of the others is still right.</returns>
        public async Task<(List<DepotInfo> Depots, List<DepotInfo> SkippedDepots)> FilterDepotsToDownloadAsync(
            DownloadArguments downloadArgs,
            List<DepotInfo> allDepots,
            CancellationToken cancellationToken = default)
        {
            var filteredDepots = new List<DepotInfo>();
            var skippedDepots = new List<DepotInfo>();
            var depotsOfUnknownApps = new List<DepotInfo>();

            foreach (var depot in allDepots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ExcludedDepots.Ids.Contains(depot.DepotId))
                {
                    continue;
                }

                // User must have access to a depot in order to download it
                if (!_steam3Session.LicenseManager.AccountHasDepotAccess(depot.DepotId))
                {
                    continue;
                }
                // Sometimes a linked ID can be an unowned app
                if (!_steam3Session.LicenseManager.AccountHasAppAccess(depot.LicenseAppId))
                {
                    continue;
                }

                AppInfo containingApp = await _appInfoHandler.FindAppAsync(
                    depot.ManifestRequestAppId,
                    cancellationToken);
                if (containingApp is { IsInvalidApp: true })
                {
                    _ansiConsole?.LogMarkupVerbose($"Depot {depot.DepotId} is left out, because the details of app {containingApp.AppId} name no type");
                    continue;
                }

                if (depot.HasOnlyUnknownTargets)
                {
                    continue;
                }

                // Checks to see if the depot supports any of the desired operating systems
                var osIsSupported = downloadArgs.OperatingSystems.Any(e => depot.SupportedOperatingSystems.Contains(e));
                if (depot.SupportedOperatingSystems.Any() && !osIsSupported)
                {
                    continue;
                }

                // Architecture
                if (depot.Architecture != null && depot.Architecture != downloadArgs.Architecture)
                {
                    continue;
                }

                // Language
                if (depot.Languages.Any() && !depot.Languages.Contains(downloadArgs.Language))
                {
                    continue;
                }

                // Low Violence
                if (depot.LowViolence != null && depot.LowViolence.Value)
                {
                    continue;
                }
                if (containingApp == null)
                {
                    (_appInfoHandler.IsUnread(depot.ManifestRequestAppId) ? skippedDepots : depotsOfUnknownApps).Add(depot);
                    continue;
                }
                filteredDepots.Add(new DepotInfo(depot));
            }
            if (filteredDepots.Empty())
            {
                skippedDepots.AddRange(depotsOfUnknownApps);
            }
            return (filteredDepots, skippedDepots);
        }

        //TODO document how this works, and why its needed
        //TODO I don't like the fact that this has to be manually called in order to have things work correctly
        public async Task BuildLinkedDepotInfoAsync(
            List<DepotInfo> depots,
            CancellationToken cancellationToken = default)
        {
            foreach (var depotInfo in depots.Where(e => e.ManifestId == null).ToList())
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Shared depots will have to go get the manifest id from the original app's depot
                AppInfo linkedApp = await _appInfoHandler.FindAppAsync(
                    depotInfo.DepotFromApp.Value,
                    cancellationToken);
                if (linkedApp == null)
                {
                    depots.Remove(depotInfo);
                    continue;
                }
                DepotInfo linkedDepot;
                await _appInfoHandler.AppDetailsLock.WaitAsync(cancellationToken);
                try
                {
                    linkedDepot = linkedApp.Depots.FirstOrDefault(e => e.DepotId == depotInfo.DepotId);
                }
                finally { _appInfoHandler.AppDetailsLock.Release(); }
                if (linkedDepot?.ManifestId == null)
                {
                    depots.Remove(depotInfo);
                    continue;
                }
                depotInfo.ManifestId = linkedDepot.ManifestId;
            }
        }

        /// <summary>
        /// Downloads all of the required manifests for a game, and then combines all of the required chunk requests into a single queue.
        /// Depots whose manifests could not be downloaded are removed from <paramref name="depots"/> and returned as skipped.
        /// </summary>
        /// <returns></returns>
        public async Task<(List<QueuedRequest> Chunks, List<DepotInfo> SkippedDepots)> BuildChunkDownloadQueueAsync(
            List<DepotInfo> depots,
            IncrementalPrefillMode mode,
            string cacheGeneration,
            bool stageBaseline = false,
            CancellationToken cancellationToken = default)
        {
            var (depotManifests, skippedDepots) = await _manifestHandler.GetAllManifestsAsync(depots, cancellationToken);

            // Queueing up chunks for each depot
            var chunkQueue = new List<QueuedRequest>();
            foreach (var depotManifest in depotManifests)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var baseline = _baselineStore.Get(depotManifest.DepotId, cacheGeneration);
                var legacySuccess = ManifestIsInSuccessfulHistory(depotManifest.DepotId, depotManifest.Id);
                if (stageBaseline && mode == IncrementalPrefillMode.Bootstrap
                    && !legacySuccess && baseline == null)
                {
                    baseline = await RecoverHistoricalBaselineAsync(depotManifest.DepotId, depots, cacheGeneration, cancellationToken);
                }
                var (dedupedChunks, stats) = IncrementalChunkPlanner.Plan(
                    depotManifest, baseline, mode, legacySuccess);
                if (stageBaseline && mode == IncrementalPrefillMode.Bootstrap && legacySuccess)
                {
                    _baselineStore.Commit(new[] { depotManifest }, cacheGeneration);
                }
                if (stats.SkippedChunks > 0)
                {
                    var queuedSize = ByteSize.FromBytes(stats.QueuedBytes);
                    var skippedSize = ByteSize.FromBytes(stats.SkippedBytes);
                    _ansiConsole?.LogMarkupVerbose(
                        $"Depot {LightYellow(depotManifest.DepotId)} incremental plan: "
                        + $"queued {Magenta(queuedSize.ToDecimalString())} from {dedupedChunks.Count} chunks; "
                        + $"avoided {Magenta(skippedSize.ToDecimalString())} from {stats.SkippedChunks} existing chunks");
                }

                foreach (ChunkData chunk in dedupedChunks)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    chunkQueue.Add(new QueuedRequest(depotManifest, chunk));
                }
            }
            // Staged only once every depot is planned, so a cancel or failure in the loop above leaves nothing staged
            // for an app that will never commit.
            if (stageBaseline && mode is (IncrementalPrefillMode.Incremental
                or IncrementalPrefillMode.Full
                or IncrementalPrefillMode.Repair))
            {
                foreach (var depotManifest in depotManifests)
                    StagePendingBaseline(depotManifest);
            }
            return (chunkQueue, skippedDepots);
        }

        /// <summary>
        /// Drops manifests prepared for an app that did not complete. A baseline must only be
        /// persisted after every queued chunk has been transferred successfully.
        /// </summary>
        internal void DiscardPendingBaselines(IEnumerable<DepotInfo> depots)
        {
            foreach (var depot in depots.Where(depot => depot.ManifestId.HasValue))
                _pendingBaselines.TryRemove((depot.DepotId, depot.ManifestId!.Value), out _);
        }

        internal void StagePendingBaseline(Manifest manifest)
            => _pendingBaselines[(manifest.DepotId, manifest.Id)] = manifest;

        internal int PendingBaselineCount => _pendingBaselines.Count;

        internal bool HasBaseline(uint depotId, string cacheGeneration) => _baselineStore.Get(depotId, cacheGeneration) != null;

        internal IncrementalBaselineStore BaselineStore => _baselineStore;

        internal bool ManifestIsInSuccessfulHistory(uint depotId, ulong manifestId)
        {
            lock (_commit)
                return ReadDownloadedDepots().TryGetValue(depotId, out var manifests) && manifests.Contains(manifestId);
        }

        private async Task<IncrementalDepotBaseline> RecoverHistoricalBaselineAsync(
            uint depotId, List<DepotInfo> currentDepots, string cacheGeneration, CancellationToken cancellationToken)
        {
            ulong[] candidates;
            lock (_commit)
                candidates = ReadDownloadedDepots().GetValueOrDefault(depotId)?.OrderByDescending(id => id).ToArray()
                    ?? Array.Empty<ulong>();
            var current = currentDepots.FirstOrDefault(depot => depot.DepotId == depotId);
            if (current == null) return null;
            foreach (var manifestId in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var historicalDepot = new DepotInfo(current) { ManifestId = manifestId };
                var request = new List<DepotInfo> { historicalDepot };
                var (manifests, skipped) = await _manifestHandler.GetAllManifestsAsync(request, cancellationToken);
                var historical = manifests.SingleOrDefault();
                if (historical == null || skipped.Count > 0) continue;
                _baselineStore.Commit(new[] { historical }, cacheGeneration);
                _ansiConsole?.LogMarkupVerbose(
                    $"Recovered historical manifest {LightYellow(manifestId)} for depot {LightYellow(depotId)}");
                return _baselineStore.Get(depotId, cacheGeneration);
            }
            _ansiConsole?.LogMarkupVerbose(
                $"No historical manifest could be recovered for changed depot {LightYellow(depotId)}");
            return null;
        }
    }
}
