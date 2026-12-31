#nullable enable

namespace SteamPrefill.Api;

internal sealed class PrefillRun
{
    // Long enough for an answer that is on its way.
    private static readonly TimeSpan CanceledRequestWait = TimeSpan.FromSeconds(2);

    internal static readonly AsyncLocal<PrefillRun?> Current = new();
    private readonly ConcurrentBag<Task> _pending = new();
    private readonly ConcurrentBag<IDisposable> _leases = new();
    private readonly ConcurrentDictionary<string, long> _bytes = new(StringComparer.Ordinal);
    internal RunOptions Options { get; }
    internal bool CacheSnapshot { get; }
    internal RunProgress Progress { get; }
    internal RequestBudget Budget { get; }
    internal ItemClaims Claims { get; }
    internal ConcurrentDictionary<string, List<DepotManifestUpdateInfo>> Depots { get; } = new(StringComparer.Ordinal);
    internal DownloadArguments Arguments { get; }
    internal string OperationId => Progress.Snapshot.OperationId;

    internal PrefillRun(RunOptions options, RunProgress progress, RequestBudget budget, ItemClaims claims,
        bool cacheSnapshot = false, IncrementalPrefillMode mode = IncrementalPrefillMode.Full,
        string cacheGeneration = AppConfig.DefaultCacheGeneration)
    {
        Options = options;
        CacheSnapshot = cacheSnapshot;
        Progress = progress;
        Budget = budget;
        Claims = claims;
        Arguments = new DownloadArguments
        {
            Force = options.Force,
            Mode = mode,
            CacheGeneration = cacheGeneration,
            MaxConcurrentRequests = options.MaxConcurrency,
            OperatingSystems = options.OperatingSystems.Select(OperatingSystem.FromValue).ToList()
        };
    }

    internal void Track(Task task) => _pending.Add(task);
    internal void Hold(IDisposable lease) => _leases.Add(lease);
    internal long Bytes(string appId) => _bytes.GetValueOrDefault(appId);
    internal void AddBytes(uint appId, int count) => _bytes.AddOrUpdate(appId.ToString(System.Globalization.CultureInfo.InvariantCulture), count, (_, previous) => previous + count);

    /// <summary>
    /// Waits for the requests the run sent and gives its claims back. A run that is canceled, also while this waits, gives
    /// up on them after <see cref="CanceledRequestWait"/>, because Steam or a CDN edge can take minutes to answer.
    /// </summary>
    internal async Task ReleaseAsync(CancellationToken cancellationToken = default)
    {
        using var giveUp = new CancellationTokenSource();
        await using CancellationTokenRegistration canceled = cancellationToken.Register(() => giveUp.CancelAfter(CanceledRequestWait));
        try
        {
            while (!_pending.IsEmpty)
            {
                var pending = new List<Task>();
                while (_pending.TryTake(out var task)) pending.Add(task);
                Task answered = Task.WhenAll(pending);
                try { await answered.WaitAsync(giveUp.Token); }
                catch (OperationCanceledException)
                {
                    // Reads the error of a request that fails after the run gave up on it.
                    _ = answered.ContinueWith(late => _ = late.Exception, CancellationToken.None,
                        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                }
                catch (Exception exception) { FileLogger.LogException("Pending Steam request failed", exception); }
            }
        }
        finally
        {
            while (_leases.TryTake(out var lease)) lease.Dispose();
        }
    }

    internal async Task CompleteAsync(CancellationToken cancellationToken = default)
    {
        await ReleaseAsync(cancellationToken);
        await Progress.CompleteAsync(_bytes.Values.Sum(), _bytes);
    }
}
