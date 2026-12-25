using LancachePrefill.Common;
using SteamKit2;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.IncrementalBaselineStoreTests;

namespace SteamPrefill.Test;

public sealed class CacheCommitTests
{
    [Fact]
    public void IncrementalBaselineIsCommittedOnlyWithSuccessfulDepotHistory()
    {
        var directory = Path.Combine(Path.GetTempPath(), "steam-baseline-commit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var successPath = Path.Combine(directory, "success.json");
        var baselinePath = Path.Combine(directory, "incremental");
        var store = new IncrementalBaselineStore(baselinePath);
        var handler = new DepotHandler(null!, null!, null!, successPath, baselineStore: store);
        var depot = new DepotInfo(new KeyValue("101"), 100) { ManifestId = 2 };
        var manifest = CreateManifest(101, 2, ("chunk", 10));
        try
        {
            handler.StagePendingBaseline(manifest);

            Assert.True(handler.MarkDownloadAsSuccessful(new() { depot }, null, null, "one"));

            Assert.Equal(0, handler.PendingBaselineCount);
            Assert.Equal(2UL, store.Get(101, "one")!.ManifestId);
            Assert.Null(store.Get(101, "two"));
            Assert.True(handler.AppIsUpToDate(new() { depot }));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void DiscardedIncrementalBaselineDoesNotAdvanceAfterFailure()
    {
        var directory = Path.Combine(Path.GetTempPath(), "steam-baseline-discard-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var store = new IncrementalBaselineStore(Path.Combine(directory, "incremental"));
        var handler = new DepotHandler(null!, null!, null!, Path.Combine(directory, "success.json"), baselineStore: store);
        var depot = new DepotInfo(new KeyValue("101"), 100) { ManifestId = 2 };
        try
        {
            handler.StagePendingBaseline(CreateManifest(101, 2, ("chunk", 10)));

            handler.DiscardPendingBaselines(new[] { depot });

            Assert.Equal(0, handler.PendingBaselineCount);
            Assert.Null(store.Get(101, "one"));
            Assert.False(handler.AppIsUpToDate(new() { depot }));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void AFailedWriteAfterADamagedListKeepsTheFileAndTheNextWriteRepairsIt()
    {
        string directory = Directory.CreateTempSubdirectory("steam-damaged-commit-").FullName;
        try
        {
            string path = Path.Combine(directory, "success.json");
            File.WriteAllText(path, "null");
            bool fail = true;
            var depots = new List<DepotInfo> { new(new KeyValue("101"), 100) { ManifestId = 1 } };
            var handler = new DepotHandler(null!, null!, null!, path, (source, destination) =>
            {
                if (fail) throw new IOException("Replacement failed.");
                File.Move(source, destination, true);
            });

            Assert.Throws<IOException>(() => handler.MarkDownloadAsSuccessful(depots, null, null, "one"));
            Assert.Equal("null", File.ReadAllText(path));
            Assert.False(handler.AppIsUpToDate(depots));

            fail = false;
            Assert.True(handler.MarkDownloadAsSuccessful(depots, null, null, "one"));
            Assert.True(new DepotHandler(null!, null!, null!, path).AppIsUpToDate(depots));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void ManagerSnapshotReplacesHistoricalHintsWithoutChangingOtherRuns()
    {
        var path = Path.Combine(Path.GetTempPath(), "steam-snapshot-" + Guid.NewGuid().ToString("N"));
        var handler = new DepotHandler(null!, null!, null!, path);
        var depots = new List<DepotInfo>
        {
            new(new KeyValue("101"), 100) { ManifestId = 1 },
            new(new KeyValue("102"), 100) { ManifestId = 2 }
        };
        handler.SetCachedManifests(new[] { (101U, 1UL), (102U, 2UL) });
        Assert.True(handler.AppIsUpToDate(depots));
        Assert.False(handler.AppIsUpToDate(depots, Array.Empty<string>()));
        Assert.False(handler.AppIsUpToDate(depots, new[] { "101:1" }));
        Assert.False(handler.AppIsUpToDate(depots, new[] { "101:1", "102:3" }));
        Assert.True(handler.AppIsUpToDate(depots, new[] { "101:1", "102:2" }));
        Assert.True(handler.AppIsUpToDate(depots));
        Assert.False(handler.AppIsUpToDate(new List<DepotInfo>()));

        var missingManifest = new DepotInfo(new KeyValue("103"), 100);
        var zeroManifest = new DepotInfo(new KeyValue("104"), 100) { ManifestId = 0 };
        handler.SetCachedManifests(new[] { (103U, 3UL), (104U, 0UL) });
        Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { missingManifest }));
        Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { missingManifest }, new[] { "103:3" }));
        Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { zeroManifest }));
        Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { zeroManifest }, new[] { "104:0" }));
    }

    [Theory]
    [InlineData("terminal")]
    [InlineData("commit")]
    [InlineData("throw")]
    public async Task DepotCommitSharesAppTerminalBoundary(string ordering)
    {
        var directory = Path.Combine(Path.GetTempPath(), "steam-commit-order-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "success.json");
        var progress = new RunProgress("operation", "instance", new RunOptions { AppIds = new[] { "100" }, MaxConcurrency = 1 });
        var item = new RunItemSnapshot { AppId = "100", Name = "Game", State = "completed", Result = "completed", TotalBytes = 3, BytesTransferred = 3 };
        var first = new DepotInfo(new KeyValue("101"), 100) { ManifestId = 1 };
        var second = new DepotInfo(new KeyValue("102"), 100) { ManifestId = 2 };
        var replaced = 0;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var failure = new IOException("Replacement failed.");
        var handler = new DepotHandler(null!, null!, null!, path, (source, destination) =>
        {
            entered.TrySetResult();
            if (ordering == "throw") throw failure;
            if (ordering == "commit" && !release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
            File.Move(source, destination, true);
            Interlocked.Increment(ref replaced);
        });
        try
        {
            var before = progress.Snapshot;
            if (ordering == "terminal")
            {
                Assert.True(progress.TryChooseTerminal("canceled"));
                var terminal = progress.Snapshot;
                Assert.False(handler.MarkDownloadAsSuccessful(new() { first, second }, progress, item, AppConfig.DefaultCacheGeneration));
                Assert.False(entered.Task.IsCompleted);
                Assert.Equal(terminal, progress.Snapshot);
                Assert.False(handler.AppIsUpToDate(new() { first, second }));
                Assert.Empty(Directory.GetFiles(directory));
            }
            else if (ordering == "throw")
            {
                Assert.Same(failure, Assert.Throws<IOException>(() => handler.MarkDownloadAsSuccessful(new() { first, second }, progress, item, AppConfig.DefaultCacheGeneration)));
                Assert.Equal(before, progress.Snapshot);
                Assert.False(handler.AppIsUpToDate(new() { first, second }));
                Assert.Empty(Directory.GetFiles(directory));
            }
            else
            {
                var committing = Task.Run(() => handler.MarkDownloadAsSuccessful(new() { first, second }, progress, item, AppConfig.DefaultCacheGeneration));
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var canceling = Task.Run(() => progress.TryChooseTerminal("canceled"));
                release.Set();
                Assert.True(await committing.WaitAsync(TimeSpan.FromSeconds(5)));
                Assert.True(await canceling.WaitAsync(TimeSpan.FromSeconds(5)));
                await progress.CompleteAsync();
                Assert.Equal(1, replaced);
                Assert.True(handler.AppIsUpToDate(new() { first, second }));
                Assert.True(new DepotHandler(null!, null!, null!, path).AppIsUpToDate(new() { first, second }));
                Assert.Equal("canceled", progress.Snapshot.State);
                Assert.Equal(1, progress.Snapshot.CompletedApps);
                Assert.Equal(3, progress.Snapshot.BytesTransferred);
                Assert.Equal(before.Sequence + 2, progress.Snapshot.Sequence);
                Assert.Single(Directory.GetFiles(directory));
            }
        }
        finally
        {
            release.Set();
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task ConcurrentDepotCommitsMergeAndFailedReplacementPreservesBothCopies()
    {
        var directory = Path.Combine(Path.GetTempPath(), "steam-commits-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "success.json");
        var fail = false;
        var handler = new DepotHandler(null!, null!, null!, path, (source, destination) =>
        {
            if (fail) throw new IOException("Replacement failed.");
            File.Move(source, destination, true);
        });
        var first = new DepotInfo(new KeyValue("101"), 100) { ManifestId = 1 };
        var second = new DepotInfo(new KeyValue("201"), 200) { ManifestId = 2 };
        var third = new DepotInfo(new KeyValue("301"), 300) { ManifestId = 3 };
        try
        {
            await Task.WhenAll(Task.Run(() => handler.MarkDownloadAsSuccessful(new() { first }, null, null, AppConfig.DefaultCacheGeneration)),
                Task.Run(() => handler.MarkDownloadAsSuccessful(new() { second }, null, null, AppConfig.DefaultCacheGeneration)));
            Assert.True(handler.AppIsUpToDate(new() { first, second }));
            var persisted = new DepotHandler(null!, null!, null!, path);
            Assert.True(persisted.AppIsUpToDate(new() { first, second }));
            var previous = File.ReadAllBytes(path);
            fail = true;
            Assert.Throws<IOException>(() => handler.MarkDownloadAsSuccessful(new() { third }, null, null, AppConfig.DefaultCacheGeneration));
            Assert.Equal(previous, File.ReadAllBytes(path));
            Assert.False(handler.AppIsUpToDate(new() { third }));
            Assert.True(handler.AppIsUpToDate(new() { first, second }));
            Assert.Single(Directory.GetFiles(directory));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void ManifestReplacementFailureKeepsThePreviousManifestReadable()
    {
        var directory = Path.Combine(Path.GetTempPath(), "steam-manifest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "manifest.bin");
        try
        {
            var manifest = (Manifest)Activator.CreateInstance(typeof(Manifest), nonPublic: true)!;
            typeof(Manifest).GetProperty(nameof(Manifest.Id))!.SetValue(manifest, 1UL);
            manifest.SaveToFile(path);
            var original = File.ReadAllBytes(path);
            typeof(Manifest).GetProperty(nameof(Manifest.Id))!.SetValue(manifest, 2UL);
            Assert.Throws<IOException>(() => manifest.SaveToFile(path, (_, _) => throw new IOException("Replacement failed.")));
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Equal(1UL, Manifest.LoadFromFile(path).Id);
            Assert.Single(Directory.GetFiles(directory));
        }
        finally { Directory.Delete(directory, true); }
    }
}
