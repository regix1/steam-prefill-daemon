using System.Net;
using System.Net.Http;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class AbandonedStatusReadsLeaveAServerTests
{
    private const string Generation = "g1";

    // Steam lists five cacheable servers.  A version 2 cache check of five outdated apps is given up on at its
    // deadline while four manifest downloads are still out; the edge never answers, so those downloads keep their
    // servers.  A second check started after it must still leave the free server to a prefill download.
    [Fact(Timeout = 60_000)]
    public async Task ACheckAbandonedWhileManifestDownloadsAreOut_LeavesAServerForAPrefill()
    {
        var servers = Enumerable.Range(0, 5).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index)).ToArray();
        using var harness = new ManagerHarness(steamServers: servers);
        var appIds = Enumerable.Range(0, 5).Select(index => (uint)(4100 + index * 10)).ToList();
        foreach (var appId in appIds) harness.AddOutdatedGame(appId, Generation);

        // The reserve ends the check 2 s before its expiry, so about 1 s after it starts.
        var check = harness.CheckOutdatedAsync(appIds, DateTimeOffset.UtcNow.AddSeconds(3), Generation);
        for (var sent = 0; sent < 4; sent++)
        {
            Assert.True(await harness.ManifestRequests.WaitAsync(TimeSpan.FromSeconds(10)),
                $"the check had only {sent} manifest downloads out");
        }
        await check.WaitAsync(TimeSpan.FromSeconds(20));

        using var stop = new CancellationTokenSource();
        var second = harness.CheckOutdatedAsync(appIds, DateTimeOffset.UtcNow.AddMinutes(5), Generation, stop.Token);
        await Task.Delay(TimeSpan.FromSeconds(1));

        using var download = new DownloadHandler(new TestConsole(), harness.Pool, harness.Chunks, "cache.invalid");
        var failure = await Record.ExceptionAsync(() => download.DownloadQueuedChunksAsync(
            new List<QueuedRequest> { default }, new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 4901));
        stop.Cancel();
        await Record.ExceptionAsync(() => second);

        Assert.False(failure is CdnExhaustionException,
            "a cache check given up at its deadline left four manifest downloads out, and a prefill download started "
            + $"beside the next check found no CDN server: {failure?.Message}");
    }

    // When the pool is empty and the only live status read hits a server fault and discards its server, a concurrent
    // prefill download and a concurrent status read waiting for a server must keep waiting across the pool refill
    // rather than failing with CdnExhaustionException between the discard and the refill answer.
    [Fact(Timeout = 60_000)]
    public async Task APrefillAndStatusReadWaitingOnADiscardedStatusRead_GetAServerFromTheRefill()
    {
        var initialFirst = DaemonReliabilityTests.CreateCdnServer("cdn-0");
        var initialSecond = DaemonReliabilityTests.CreateCdnServer("cdn-1");
        var refilledServers = Enumerable.Range(0, 7).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index)).ToArray();
        var refillEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRefill = new TaskCompletionSource<Server[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstStatusEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failFirstStatus = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondStatusCodeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondStatusCode = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstPrefillEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstPrefill = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var pool = new CdnPool(new TestConsole(), async () =>
        {
            refillEntered.TrySetResult();
            return await releaseRefill.Task;
        });
        pool.AvailableServerEndpoints.Push(initialFirst);
        pool.AvailableServerEndpoints.Push(initialSecond);

        var firstDepot = new DepotInfo(new KeyValue("5101"), 5100) { ManifestId = 1 };
        var secondDepot = new DepotInfo(new KeyValue("5201"), 5200) { ManifestId = 1 };
        var manifestHandler = new ManifestHandler(
            new TestConsole(),
            pool,
            async depot =>
            {
                if (depot.DepotId == secondDepot.DepotId)
                {
                    secondStatusCodeEntered.TrySetResult();
                    await releaseSecondStatusCode.Task;
                }
                return 1UL;
            },
            (depot, _, _) =>
            {
                if (depot.DepotId == firstDepot.DepotId && !firstStatusEntered.Task.IsCompleted)
                {
                    firstStatusEntered.TrySetResult();
                    return failFirstStatus.Task;
                }
                return Task.FromResult(OneChunkManifest());
            });

        using var firstPrefillHandler = new DownloadHandler(new TestConsole(), pool, new CdnAuthorizationTests.CallbackHandler(async (_, ct) =>
        {
            firstPrefillEntered.TrySetResult();
            await releaseFirstPrefill.Task.WaitAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) };
        }), "cache.invalid");
        using var secondPrefillHandler = new DownloadHandler(new TestConsole(), pool, new CdnAuthorizationTests.CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })), "cache.invalid");

        try
        {
            var firstStatusRead = manifestHandler.GetAllManifestsAsync(new List<DepotInfo> { new DepotInfo(firstDepot) });
            await firstStatusEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));

            var firstPrefill = firstPrefillHandler.DownloadQueuedChunksAsync(
                new List<QueuedRequest> { default }, new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 5901);
            await firstPrefillEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));

            var secondStatusRead = manifestHandler.GetAllManifestsAsync(new List<DepotInfo> { new DepotInfo(secondDepot) });
            await secondStatusCodeEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            releaseSecondStatusCode.TrySetResult();

            var secondPrefill = Task.Run(() => secondPrefillHandler.DownloadQueuedChunksAsync(
                new List<QueuedRequest> { default }, new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 5902));
            await Task.Delay(TimeSpan.FromMilliseconds(100));

            failFirstStatus.TrySetException(new TimeoutException("CDN edge timed out."));
            await refillEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await Task.Delay(TimeSpan.FromMilliseconds(1800));
            releaseRefill.TrySetResult(refilledServers);
            releaseFirstPrefill.TrySetResult();

            bool? secondPrefillCompleted = null;
            var secondPrefillFailure = await Record.ExceptionAsync(async () =>
                secondPrefillCompleted = await secondPrefill.WaitAsync(TimeSpan.FromSeconds(10)));
            var (secondManifests, secondSkipped) = await secondStatusRead.WaitAsync(TimeSpan.FromSeconds(10));
            await firstStatusRead.WaitAsync(TimeSpan.FromSeconds(10));
            await firstPrefill.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.True(secondPrefillFailure == null && secondPrefillCompleted == true,
                "a concurrent prefill download waiting on the last live status read failed when that read discarded its "
                + $"server and started a refill: {secondPrefillFailure?.GetType().Name}: {secondPrefillFailure?.Message}");
            Assert.True(secondSkipped.Count == 0 && secondManifests.Count == 1,
                "a concurrent status read waiting on the last live status read skipped its depot while the discard refill ran");
        }
        finally
        {
            releaseSecondStatusCode.TrySetResult();
            failFirstStatus.TrySetResult(OneChunkManifest());
            releaseRefill.TrySetResult(refilledServers);
            releaseFirstPrefill.TrySetResult();
            File.Delete(firstDepot.ManifestFileName);
            File.Delete(secondDepot.ManifestFileName);
        }
    }
}
