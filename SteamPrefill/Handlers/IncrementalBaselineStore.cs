namespace SteamPrefill.Handlers
{
    /// <summary>
    /// Persists the chunk inventory of the last successfully completed manifest for each depot.
    /// This is deliberately stored under Config rather than the disposable manifest cache.
    /// Each cache generation keeps its own folder, <c>&lt;root&gt;/&lt;generation&gt;/</c>, so a run under one
    /// generation never reads or removes another generation's baselines.
    /// </summary>
    public sealed class IncrementalBaselineStore
    {
        private readonly object _gate = new();
        private readonly string _root;
        private readonly Action<string, string> _replace;

        public IncrementalBaselineStore(string path = null, Action<string, string> replace = null)
        {
            _root = path ?? AppConfig.IncrementalStatePath;
            _replace = replace ?? ((source, destination) => File.Move(source, destination, true));
        }

        public IncrementalDepotBaseline Get(uint depotId, string cacheGeneration)
        {
            lock (_gate)
            {
                var path = DepotPath(depotId, cacheGeneration);
                Manifest manifest;
                try
                {
                    manifest = Manifest.LoadFromFile(path);
                }
                catch (Exception damaged) when (damaged is ProtoException or EndOfStreamException or OverflowException)
                {
                    // A partial or damaged baseline must never prevent a safe full-prefill fallback. A read that
                    // failed says nothing about the content, so it goes up and the file stays.
                    File.Delete(path);
                    return null;
                }
                if (manifest == null) return null;
                // A chunk without an id cannot be compared with the current manifest, so the file is damaged too.
                if (manifest.DepotId != depotId || manifest.Files.Any(file => file.Chunks.Any(chunk => chunk.ChunkId == null)))
                {
                    File.Delete(path);
                    return null;
                }
                return new IncrementalDepotBaseline
                {
                    ManifestId = manifest.Id,
                    Chunks = manifest.Files.SelectMany(file => file.Chunks)
                        .GroupBy(chunk => chunk.ChunkId, StringComparer.Ordinal)
                        .ToDictionary(group => group.Key, group => group.First().CompressedLength,
                            StringComparer.Ordinal)
                };
            }
        }

        public void Commit(IEnumerable<Manifest> manifests, string cacheGeneration)
        {
            lock (_gate)
            {
                Directory.CreateDirectory(Path.Combine(_root, cacheGeneration));
                foreach (var manifest in manifests)
                {
                    manifest.SaveToFile(DepotPath(manifest.DepotId, cacheGeneration), _replace);
                }
            }
        }

        public int Clear()
        {
            lock (_gate)
            {
                var count = Directory.Exists(_root)
                    ? Directory.EnumerateFiles(_root, "*.bin", SearchOption.AllDirectories).Count()
                    : 0;
                if (Directory.Exists(_root)) Directory.Delete(_root, true);
                return count;
            }
        }

        // A test replaces the delete to fail it: the folders sit on the config volume, and the daemon runs as root.
        internal static Action<string, bool> DeleteDirectory { get; set; } = Directory.Delete;

        /// <summary>
        /// Deletes the folder of every generation not in <paramref name="kept"/>.
        /// </summary>
        public void DeleteOtherGenerations(IReadOnlySet<string> kept)
        {
            lock (_gate)
            {
                // The root exists only once a run has committed a baseline.
                if (!Directory.Exists(_root)) return;
                foreach (var folder in Directory.GetDirectories(_root))
                {
                    if (!kept.Contains(Path.GetFileName(folder))) DeleteDirectory(folder, true);
                }
            }
        }

        // The generation is a folder name the socket command validated; the file name keeps the numeric depot id.
        private string DepotPath(uint depotId, string cacheGeneration) => Path.Combine(_root, cacheGeneration, $"{depotId}.bin");
    }

    public static class IncrementalChunkPlanner
    {
        public static (List<ChunkData> Chunks, IncrementalQueueStats Stats) Plan(
            Manifest current, IncrementalDepotBaseline baseline, IncrementalPrefillMode mode,
            bool legacySuccess = false)
        {
            var all = current.Files.SelectMany(file => file.Chunks)
                .DistinctBy(chunk => chunk.ChunkId)
                .ToList();
            var totalBytes = all.Sum(chunk => (long)chunk.CompressedLength);
            var useBaseline = mode is IncrementalPrefillMode.Incremental or IncrementalPrefillMode.DryRun
                || mode == IncrementalPrefillMode.Bootstrap && baseline != null;
            var bootstrapCurrent = mode == IncrementalPrefillMode.Bootstrap && legacySuccess;
            var queued = bootstrapCurrent
                ? new List<ChunkData>()
                : useBaseline && baseline != null
                ? all.Where(chunk => !baseline.Chunks.ContainsKey(chunk.ChunkId)).ToList()
                : all;
            var queuedBytes = queued.Sum(chunk => (long)chunk.CompressedLength);
            return (queued, new IncrementalQueueStats(all.Count, totalBytes, queued.Count, queuedBytes));
        }
    }
}
