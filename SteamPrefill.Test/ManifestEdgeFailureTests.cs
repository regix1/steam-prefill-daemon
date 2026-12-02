using System.Net;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;

namespace SteamPrefill.Test;

public sealed class ManifestEdgeFailureTests
{
    // A manifest 403 with no CDN token to send, or one that comes back after a fresh token, is Steam refusing this
    // account the depot, which is the same on every edge.  Each of the three attempts took a healthy shared edge and
    // dropped it for that refusal, so every later run in the process lost those edges.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusedManifest_KeepsEveryEdgeInThePool(bool authorized)
    {
        var console = new TestConsole();
        var calls = 0;
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            var number = Interlocked.Increment(ref calls);
            (string Token, DateTime Expiration) answer = authorized
                ? ("authkey=" + number, DateTime.UtcNow.AddHours(1))
                : (null!, DateTime.UtcNow.AddMinutes(2));
            return Task.FromResult(answer);
        });
        var edges = Enumerable.Range(0, 6).Select(i => DaemonReliabilityTests.CreateCdnServer($"edge-{i}")).ToList();
        foreach (var edge in edges)
            pool.AvailableServerEndpoints.Push(edge);
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, _, _) =>
            Task.FromException<DepotManifest>(new SteamKitWebRequestException("403", new HttpResponseMessage(HttpStatusCode.Forbidden))));
        var depot = DaemonReliabilityTests.CreateUncachedDepot();

        var (manifests, skipped) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });

        Assert.Empty(manifests);
        Assert.Same(depot, Assert.Single(skipped));
        var available = pool.AvailableServerEndpoints.Select(server => server.Host).ToHashSet(StringComparer.Ordinal);
        var dropped = edges.Select(edge => edge.Host).Where(host => !available.Contains(host)).ToList();
        Assert.True(dropped.Count == 0, $"the refused manifest dropped {string.Join(", ", dropped)} from the pool");
    }

    // The manifest download is an HTTP request to a CDN edge, not an account request.  An edge that goes silent
    // past the attempt's 20 s limit is a bad edge: the attempt retries on another one.  A 403 that needs a fresh
    // token waits for Steam's one-at-a-time account chain, and that wait holds no share of the run's request limit,
    // as the chunk path's token wait holds none.  Before, the silent edge ended the whole run as a lost Steam
    // session, and the token wait kept the attempt's permit.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ManifestOnASilentEdgeOrWaitingForAToken_RetriesWithoutEndingTheRun(bool silentEdge)
    {
        var console = new TestConsole();
        using var budget = new RequestBudget(4);
        var lateToken = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenWaiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            tokenWaiting.TrySetResult();
            return lateToken.Task;
        });
        pool.AvailableServerEndpoints.Push(DaemonReliabilityTests.CreateCdnServer("answering"));
        pool.AvailableServerEndpoints.Push(DaemonReliabilityTests.CreateCdnServer("silent"));
        var silent = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, server, token) =>
        {
            if (silentEdge && server.Host == "silent")
                return silent.Task;
            if (!silentEdge && token != "authkey=late")
                return Task.FromException<DepotManifest>(new SteamKitWebRequestException("403", new HttpResponseMessage(HttpStatusCode.Forbidden)));
            return Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() });
        });
        var depot = DaemonReliabilityTests.CreateUncachedDepot();
        try
        {
            var download = Task.Run(async () =>
            {
                var options = new RunOptions { AppIds = ["1172470"], MaxConcurrency = 4 };
                PrefillRun.Current.Value = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
                return await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });
            });

            var permitsDuringTheTokenWait = 0;
            if (!silentEdge)
            {
                try
                {
                    await tokenWaiting.Task.WaitAsync(TimeSpan.FromSeconds(10));
                    permitsDuringTheTokenWait = budget.ActiveRequests;
                }
                finally
                {
                    lateToken.TrySetResult(("authkey=late", DateTime.UtcNow.AddHours(1)));
                }
            }

            // The bound only turns a download that never ends into a failure instead of a hung test.
            var failure = await Record.ExceptionAsync(() => download.WaitAsync(TimeSpan.FromMinutes(2)));

            Assert.False(failure is SteamConnectionException, $"the run ended as a lost Steam session: {failure}");
            Assert.Null(failure);
            Assert.Single((await download).Manifests);
            Assert.True(permitsDuringTheTokenWait == 0,
                $"the manifest held {permitsDuringTheTokenWait} of the run's permits while it waited for its token");
        }
        finally
        {
            silent.TrySetCanceled();
            File.Delete(depot.ManifestFileName);
        }
    }
}
