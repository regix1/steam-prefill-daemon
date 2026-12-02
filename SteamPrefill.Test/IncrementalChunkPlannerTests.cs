using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.IncrementalBaselineStoreTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class IncrementalChunkPlannerTests
{
    private const uint AppId = 4100;

    [Fact(Timeout = 60_000)]
    public async Task UpdateSizeCountsOnlyChunksMissingFromTheGenerationBaseline()
    {
        using var harness = UpdatedGame(out var depotId);

        Assert.Equal(3, (await CheckUpdateAsync(harness, depotId, "g1")).DownloadSize);
        Assert.Equal(0, (await CheckUpdateAsync(harness, depotId, "g2")).DownloadSize);
        var refused = await InvokeAsync(harness.Commands, CacheCheck(depotId, ".."));
        Assert.Equal("invalid-cache-generation", refused.ErrorCode);
    }

    [Fact(Timeout = 60_000)]
    public async Task IncrementalRunSendsExactlyTheChunksTheUpdateSizeCounted()
    {
        using var harness = UpdatedGame(out var depotId);
        var size = (await CheckUpdateAsync(harness, depotId, "g1")).DownloadSize;
        var run = harness.PrefillRequest(await harness.StatusAsync(), AppId);
        run.Parameters!["mode"] = "incremental";
        run.Parameters["cacheGeneration"] = "g1";

        Assert.True((await InvokeAsync(harness.Commands, run)).Success);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal("completed", harness.Owner.GetOperation(run.Id!)!.State);
        // Only chunk c is sent, and the test cache answers each chunk with its 3 bytes.
        Assert.Equal(1, harness.Chunks.Requests);
        Assert.Equal(3, size);
    }

    // The game's depot holds chunks a and b in generation g1's baseline, and Steam's current manifest adds c.
    private static ManagerHarness UpdatedGame(out uint depotId)
    {
        var harness = new ManagerHarness();
        depotId = harness.AddGame(AppId).Depots[0].DepotId;
        harness.Baselines.Commit(new[] { CreateManifest(depotId, 1, (SteamChunkId(1), 5), (SteamChunkId(2), 7)) }, "g1");
        harness.ManifestReply.TrySetResult(new DepotManifest
        {
            Files = new List<DepotManifest.FileData>
            {
                new() { Chunks = new List<DepotManifest.ChunkData> { SteamChunk(1, 5), SteamChunk(2, 7), SteamChunk(3, 3) } }
            }
        });
        return harness;
    }

    private static DepotManifest.ChunkData SteamChunk(byte id, uint length) =>
        new() { ChunkID = Enumerable.Repeat(id, 20).ToArray(), CompressedLength = length };

    // A stored chunk id is the lowercase hex of Steam's 20-byte chunk hash.
    private static string SteamChunkId(byte id) => Convert.ToHexString(Enumerable.Repeat(id, 20).ToArray()).ToLowerInvariant();

    private static CommandRequest CacheCheck(uint depotId, string generation) => new()
    {
        Id = Guid.NewGuid().ToString("D"),
        Type = "check-cache-status",
        Parameters = new()
        {
            ["cacheStatusVersion"] = "2",
            ["appIds"] = $"[{AppId}]",
            ["cachedDepots"] = $"[{{\"appId\":{AppId},\"depotId\":{depotId},\"manifestId\":1}}]",
            ["scope"] = $"[{{\"appId\":{AppId},\"authority\":\"Snapshot\"}}]",
            ["expiresAtUtc"] = DateTimeOffset.UtcNow.AddMinutes(5).ToString("O"),
            ["cacheGeneration"] = generation
        }
    };

    private static async Task<AppCacheStatus> CheckUpdateAsync(ManagerHarness harness, uint depotId, string generation)
    {
        var answer = await InvokeAsync(harness.Commands, CacheCheck(depotId, generation));
        Assert.True(answer.Success, answer.Error);
        var app = Assert.Single(Assert.IsType<CacheStatusResult>(answer.Data).Apps);
        Assert.Equal(CacheOutcome.Outdated, app.Outcome);
        return app;
    }

    [Fact]
    public void UpdatedManifestQueuesOnlyNewChunks()
    {
        var current = CreateManifest(100, 2, ("same", 10), ("new", 20), ("new", 20));
        var baseline = new IncrementalDepotBaseline
        {
            ManifestId = 1,
            Chunks = new() { ["same"] = 10, ["removed"] = 30 }
        };

        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            current, baseline, IncrementalPrefillMode.Incremental);

        Assert.Collection(chunks, chunk => Assert.Equal("new", chunk.ChunkId));
        Assert.Equal(2, stats.TotalChunks);
        Assert.Equal(30, stats.TotalBytes);
        Assert.Equal(1, stats.QueuedChunks);
        Assert.Equal(20, stats.QueuedBytes);
        Assert.Equal(1, stats.SkippedChunks);
        Assert.Equal(10, stats.SkippedBytes);
    }

    [Theory]
    [InlineData(IncrementalPrefillMode.Full)]
    [InlineData(IncrementalPrefillMode.Repair)]
    public void FullModesQueueEveryDeduplicatedChunk(IncrementalPrefillMode mode)
    {
        var current = CreateManifest(100, 2, ("same", 10), ("new", 20), ("same", 10));
        var baseline = new IncrementalDepotBaseline
        {
            ManifestId = 1,
            Chunks = new() { ["same"] = 10 }
        };

        var (chunks, stats) = IncrementalChunkPlanner.Plan(current, baseline, mode);

        Assert.Equal(new[] { "same", "new" }, chunks.Select(chunk => chunk.ChunkId));
        Assert.Equal(2, stats.QueuedChunks);
        Assert.Equal(30, stats.QueuedBytes);
    }

    [Fact]
    public void MissingBaselineQueuesEverything()
    {
        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            CreateManifest(100, 2, ("one", 10), ("two", 20)), null, IncrementalPrefillMode.Incremental);

        Assert.Equal(2, chunks.Count);
        Assert.Equal(stats.TotalBytes, stats.QueuedBytes);
    }

    [Fact]
    public void CompletedCurrentManifestQueuesNothingEvenIfSuccessIndexWasNotCommitted()
    {
        var current = CreateManifest(100, 2, ("one", 10), ("two", 20));
        var baseline = new IncrementalDepotBaseline
        {
            ManifestId = 2,
            Chunks = new() { ["one"] = 10, ["two"] = 20 }
        };

        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            current, baseline, IncrementalPrefillMode.Incremental);

        Assert.Empty(chunks);
        Assert.Equal(30, stats.SkippedBytes);
    }

    [Fact]
    public void DryRunCalculatesTheIncrementalDifference()
    {
        var baseline = new IncrementalDepotBaseline { ManifestId = 1, Chunks = new() { ["one"] = 10 } };
        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            CreateManifest(100, 2, ("one", 10), ("two", 20)), baseline, IncrementalPrefillMode.DryRun);

        Assert.Single(chunks);
        Assert.Equal("two", chunks[0].ChunkId);
        Assert.Equal(10, stats.SkippedBytes);
    }

    [Fact]
    public void BootstrapQueuesNothingForAnExactlySuccessfulLegacyManifest()
    {
        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            CreateManifest(100, 2, ("one", 10), ("two", 20)), null,
            IncrementalPrefillMode.Bootstrap, legacySuccess: true);

        Assert.Empty(chunks);
        Assert.Equal(30, stats.SkippedBytes);
    }

    [Fact]
    public void BootstrapReportsFullGapWhenCurrentManifestWasNotSuccessful()
    {
        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            CreateManifest(100, 2, ("one", 10), ("two", 20)), null,
            IncrementalPrefillMode.Bootstrap, legacySuccess: false);

        Assert.Equal(2, chunks.Count);
        Assert.Equal(30, stats.QueuedBytes);
        Assert.Equal(0, stats.SkippedBytes);
    }

    [Fact]
    public void BootstrapUsesARecoveredHistoricalBaselineForTheDelta()
    {
        var baseline = new IncrementalDepotBaseline
        {
            ManifestId = 1,
            Chunks = new() { ["same"] = 10, ["removed"] = 30 }
        };
        var (chunks, stats) = IncrementalChunkPlanner.Plan(
            CreateManifest(100, 2, ("same", 10), ("new", 20)), baseline,
            IncrementalPrefillMode.Bootstrap, legacySuccess: false);

        Assert.Collection(chunks, chunk => Assert.Equal("new", chunk.ChunkId));
        Assert.Equal(20, stats.QueuedBytes);
        Assert.Equal(10, stats.SkippedBytes);
    }
}
