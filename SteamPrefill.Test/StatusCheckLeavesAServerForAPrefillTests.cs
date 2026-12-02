using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StatusCheckLeavesAServerForAPrefillTests
{
    private const string Generation = "g1";

    // Steam lists five cacheable servers.  A version 2 cache check sizes the updates of five outdated apps, and a
    // manifest read holds a server while the edge has not answered; here the edge never answers.  A prefill that
    // walks its apps one download after another while the check reads manifests must get a server for every one.
    [Fact(Timeout = 60_000)]
    public async Task ACacheCheckReadingManifests_LeavesAServerForEveryPrefillDownload()
    {
        var servers = Enumerable.Range(0, 5).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index)).ToArray();
        using var harness = new ManagerHarness(steamServers: servers);
        var appIds = Enumerable.Range(0, 5).Select(index => (uint)(4100 + index * 10)).ToList();
        foreach (var appId in appIds) harness.AddOutdatedGame(appId, Generation);
        using var stop = new CancellationTokenSource();
        var check = harness.CheckOutdatedAsync(appIds, DateTimeOffset.UtcNow.AddMinutes(5), Generation, stop.Token);
        // The prefill starts once the check has begun reading manifests.
        Assert.True(await harness.ManifestRequests.WaitAsync(TimeSpan.FromSeconds(10)), "the check read no manifest");

        using var download = new DownloadHandler(new TestConsole(), harness.Pool, harness.Chunks, "cache.invalid");
        const int prefillApps = 200;
        Exception? failure = null;
        var failedAt = 0;
        for (var app = 1; app <= prefillApps && failure == null; app++)
        {
            failure = await Record.ExceptionAsync(() => download.DownloadQueuedChunksAsync(
                new List<QueuedRequest> { default }, new DownloadArguments { MaxConcurrentRequests = 1 }, appId: (uint)(4900 + app)));
            failedAt = app;
        }
        stop.Cancel();
        await Record.ExceptionAsync(() => check);

        Assert.False(failure is CdnExhaustionException,
            $"while a cache check read the manifests of outdated apps, the download of app {failedAt} of a {prefillApps}-app prefill found no CDN server: {failure?.Message}");
    }
}
