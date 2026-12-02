namespace SteamPrefill.Models
{
    public sealed class DownloadArguments
    {
        private int _maxConcurrentRequests = AppConfig.MaxConcurrencyOverride ?? 128;

        /// <summary>
        /// When set to true, always run the download, regardless of if the app has been previously downloaded, except in a
        /// dry run or a bootstrap, which send no chunks.
        /// </summary>
        public bool Force { get; set; }

        /// <summary>
        /// How chunks are planned against the last successful baseline.  <see cref="Force"/> selects full mode, except
        /// for a dry run or a bootstrap, which keep their mode.
        /// </summary>
        public IncrementalPrefillMode Mode { get; set; } = IncrementalPrefillMode.Full;

        /// <summary>
        /// The cache generation whose baselines this run reads and writes.
        /// </summary>
        public string CacheGeneration { get; set; } = AppConfig.DefaultCacheGeneration;

        /// <summary>
        /// Determines which unit to display the download speed in.
        /// </summary>
        public TransferSpeedUnit TransferSpeedUnit { get; set; } = TransferSpeedUnit.Bits;

        /// <summary>
        /// Limits the maximum number of requests that can be in flight at any one time.  Does not guarantee there will always be that
        /// many, it is just an upper limit.
        ///
        /// The default of 128 is the most the prefill protocol allows, the same limit the daemon uses when a run picks none.
        /// </summary>
        public int MaxConcurrentRequests
        {
            get => _maxConcurrentRequests;
            set => _maxConcurrentRequests = value;
        }

        /// <summary>
        /// Determines which Operating System specific depots should be included in the download.
        /// </summary>
        public List<OperatingSystem> OperatingSystems { get; set; } = new List<OperatingSystem> { OperatingSystem.Windows };

        public Architecture Architecture { get; init; } = Architecture.x64;
        public Language Language { get; init; } = Language.English;
    }
}
