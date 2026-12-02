using SteamPrefill.Api;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class PlanModesSendNoChunksTests
{
    // A dry run only reports the plan, and a bootstrap only records baselines, so neither sends a chunk to the cache.
    // Adding force to either one turned the run into a full forced download of the whole app.
    [Theory(Timeout = 30_000)]
    [InlineData("dry-run")]
    [InlineData("bootstrap")]
    public async Task PlanModeWithForce_SendsNoChunkToTheCache(string mode)
    {
        using var harness = new ManagerHarness();
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        harness.AddGame(4100);
        var status = await harness.StatusAsync();
        var run = harness.PrefillRequest(status, 4100);
        run.Parameters!["mode"] = mode;
        run.Parameters["force"] = "true";

        Assert.True((await InvokeAsync(harness.Commands, run)).Success);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(harness.Chunks.Requests == 0,
            $"a {mode} run with force sent {harness.Chunks.Requests} chunk requests to the cache");
    }
}
