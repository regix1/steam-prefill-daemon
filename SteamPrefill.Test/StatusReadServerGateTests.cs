using SteamKit2;
using SteamPrefill.Api;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StatusReadServerGateTests
{
    private const string Generation = "g1";

    // Status reads download manifests one server at a time.  When a check's deadline ends while one app's read holds
    // the server and another app waits its turn, the wait that was canceled must not give the turn back twice or keep
    // it, so a later check still sizes once the abandoned read's edge answers.
    [Fact(Timeout = 60_000)]
    public async Task ADeadlineWhileAReadWaitsItsTurn_LeavesTheNextCheckAbleToSize()
    {
        using var harness = new ManagerHarness();
        var appIds = new List<uint> { 4100, 4110 };
        foreach (var appId in appIds) harness.AddOutdatedGame(appId, Generation);

        Task<CacheStatusResult> Check(List<uint> apps, DateTimeOffset expiresAtUtc) =>
            harness.CheckOutdatedAsync(apps, expiresAtUtc, Generation);

        // The reserve ends the first check 2 s before its expiry, so about 1 s after it starts.
        var first = Check(appIds, DateTimeOffset.UtcNow.AddSeconds(3));
        Assert.True(await harness.ManifestRequests.WaitAsync(TimeSpan.FromSeconds(10)), "the first check sent no manifest read");
        var firstAnswer = await first.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.All(firstAnswer.Apps, app => Assert.Equal(CacheOutcome.Outdated, app.Outcome));

        // The abandoned read's edge answers now, which gives its server back.
        harness.ManifestReply.TrySetResult(new DepotManifest
        {
            Files = new List<DepotManifest.FileData>
            {
                new() { Chunks = new List<DepotManifest.ChunkData> { new() { ChunkID = Enumerable.Repeat((byte)3, 20).ToArray(), CompressedLength = 3 } } }
            }
        });

        var second = await Check(new List<uint> { 4110 }, DateTimeOffset.UtcNow.AddSeconds(30)).WaitAsync(TimeSpan.FromSeconds(20));

        var app = Assert.Single(second.Apps);
        Assert.Equal(CacheOutcome.Outdated, app.Outcome);
        Assert.Equal(3, app.DownloadSize);
    }
}
