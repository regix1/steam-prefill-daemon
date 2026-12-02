using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

public sealed class SilentManifestEdgePermitTests
{
    public enum AbandonedRequestEnds
    {
        WhenTheAttemptGivesUp,
        AfterTheRetryIsSent
    }

    // At a request limit of 1, a manifest attempt that gives up on a silent edge after its 20 s bound leaves its
    // request running in SteamKit, which ends it only at its own 60 s timeout.  The retry on the next edge must start
    // after the 20 s bound, not wait for that abandoned request to give the run's only permit back.
    [Theory]
    [InlineData(AbandonedRequestEnds.WhenTheAttemptGivesUp)]
    [InlineData(AbandonedRequestEnds.AfterTheRetryIsSent)]
    public async Task SilentEdgeAtALimitOfOne_RetriesOnTheNextEdgeWithoutWaitingForTheAbandonedRequest(AbandonedRequestEnds order)
    {
        var console = new TestConsole();
        using var budget = new RequestBudget(1);
        var answering = CreateCdnServer("answering");
        var silent = CreateCdnServer("silent");
        var abandoned = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        // Asked for servers when the silent edge is dropped, which is when the attempt has given up on it.
        var pool = new CdnPool(console, () =>
        {
            if (order == AbandonedRequestEnds.WhenTheAttemptGivesUp)
                abandoned.TrySetCanceled();
            return Task.FromResult(new[] { answering, silent });
        });
        pool.AvailableServerEndpoints.Push(answering);
        pool.AvailableServerEndpoints.Push(silent);
        var retrySent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, server, _) =>
        {
            if (server.Host == silent.Host)
                return abandoned.Task;
            retrySent.TrySetResult();
            return Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() });
        });
        var depot = CreateUncachedDepot();
        try
        {
            var read = Task.Run(async () =>
            {
                var options = new RunOptions { AppIds = ["1172470"], MaxConcurrency = 1 };
                PrefillRun.Current.Value = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
                return await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });
            });

            // The attempt's bound is 20 s and the retry waits 0.5 s more, so 60 s is well past the promised start
            // and short of nothing but a retry held behind the abandoned request.
            var retryWait = await Record.ExceptionAsync(() => retrySent.Task.WaitAsync(TimeSpan.FromSeconds(60)));

            Assert.True(retryWait == null,
                $"at a limit of 1, with the abandoned request ending {order}, the retry on the next edge was not sent within 60 s");
            Assert.Single((await read.WaitAsync(TimeSpan.FromSeconds(30))).Manifests);
        }
        finally
        {
            abandoned.TrySetCanceled();
            File.Delete(depot.ManifestFileName);
        }
    }
}
