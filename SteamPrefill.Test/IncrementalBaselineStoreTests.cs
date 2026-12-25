using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class IncrementalBaselineStoreTests
{
    [Fact]
    public void CommitIsPersistedAndGenerationChangeInvalidatesIt()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[] { CreateManifest(100, 2, ("one", 10), ("two", 20)) }, "generation-one");

            var loaded = new IncrementalBaselineStore(path).Get(100, "generation-one");
            Assert.NotNull(loaded);
            Assert.Equal(2UL, loaded!.ManifestId);
            Assert.Equal(2, loaded.Chunks.Count);
            Assert.Null(new IncrementalBaselineStore(path).Get(100, "generation-two"));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void FailedAtomicReplacementPreservesPreviousBaseline()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var original = new IncrementalBaselineStore(path);
            original.Commit(new[] { CreateManifest(100, 1, ("old", 10)) }, "one");
            var depotPath = Path.Combine(path, "one", "100.bin");
            var bytes = File.ReadAllBytes(depotPath);
            var failing = new IncrementalBaselineStore(path, (_, _) => throw new IOException("failed"));

            Assert.Throws<IOException>(() => failing.Commit(new[] { CreateManifest(100, 2, ("new", 20)) }, "one"));
            Assert.Equal(bytes, File.ReadAllBytes(depotPath));
            Assert.Equal(1UL, new IncrementalBaselineStore(path).Get(100, "one")!.ManifestId);
            Assert.Single(Directory.GetFiles(path, "*", SearchOption.AllDirectories));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void ClearRemovesPersistentState()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[] { CreateManifest(100, 1, ("old", 10)) }, "one");
            store.Commit(new[] { CreateManifest(200, 1, ("other", 10)) }, "two");
            Assert.Equal(2, store.Clear());
            Assert.False(Directory.Exists(path));
            Assert.Null(store.Get(100, "one"));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void CorruptBaselineIsRemovedAndTreatedAsMissing()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[] { CreateManifest(100, 1, ("old", 10)) }, "one");
            var depotPath = Path.Combine(path, "one", "100.bin");
            File.WriteAllText(depotPath, "not a protobuf manifest");

            Assert.Null(store.Get(100, "one"));
            Assert.False(File.Exists(depotPath));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void UpdatingOneDepotDoesNotRewriteAnotherDepot()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[]
            {
                CreateManifest(100, 1, ("old", 10)),
                CreateManifest(200, 1, ("stable", 20))
            }, "one");
            var stablePath = Path.Combine(path, "one", "200.bin");
            var bytes = File.ReadAllBytes(stablePath);
            var modified = File.GetLastWriteTimeUtc(stablePath);

            store.Commit(new[] { CreateManifest(100, 2, ("new", 30)) }, "one");

            Assert.Equal(bytes, File.ReadAllBytes(stablePath));
            Assert.Equal(modified, File.GetLastWriteTimeUtc(stablePath));
            Assert.Equal(2UL, store.Get(100, "one")!.ManifestId);
            Assert.Equal(1UL, store.Get(200, "one")!.ManifestId);
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void EachGenerationKeepsItsOwnBaselines()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[] { CreateManifest(1, 10, ("one", 10)) }, "a");
            store.Commit(new[] { CreateManifest(2, 20, ("two", 20)) }, "b");

            Assert.Equal(10UL, store.Get(1, "a")!.ManifestId);
            Assert.Equal(20UL, store.Get(2, "b")!.ManifestId);
            Assert.Null(store.Get(1, "b"));

            store.Commit(new[] { CreateManifest(1, 11, ("three", 30)) }, "a");

            Assert.Equal(11UL, store.Get(1, "a")!.ManifestId);
            Assert.Equal(20UL, store.Get(2, "b")!.ManifestId);
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void BaselineWithAChunkWithoutAnIdIsRemovedAndTreatedAsMissing()
    {
        var directory = TemporaryDirectory();
        var path = Path.Combine(directory, "state");
        try
        {
            var store = new IncrementalBaselineStore(path);
            store.Commit(new[] { CreateManifest(5, 1, (null!, 10)) }, "one");
            var depotPath = Path.Combine(path, "one", "5.bin");
            Assert.True(File.Exists(depotPath));

            Assert.Null(store.Get(5, "one"));
            Assert.False(File.Exists(depotPath));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void ABaselineCutShortOrOfAnotherDepotIsRemovedAndTreatedAsMissing()
    {
        string directory = TemporaryDirectory();
        try
        {
            var store = new IncrementalBaselineStore(directory);
            store.Commit(new[] { CreateManifest(100, 1, ("one", 10), ("two", 300)) }, "one");
            string record = Path.Combine(directory, "one", "100.bin");
            byte[] whole = File.ReadAllBytes(record);
            List<byte[]> damaged = Enumerable.Range(0, whole.Length).Select(length => whole[..length]).ToList();
            damaged.Add(Enumerable.Repeat((byte)0xFF, 32).ToArray());
            store.Commit(new[] { CreateManifest(200, 1, ("other", 10)) }, "one");
            damaged.Add(File.ReadAllBytes(Path.Combine(directory, "one", "200.bin")));

            foreach (byte[] content in damaged)
            {
                File.WriteAllBytes(record, content);
                Assert.Null(store.Get(100, "one"));
                Assert.False(File.Exists(record), $"{Convert.ToHexString(content)} was kept");
            }
        }
        finally { Directory.Delete(directory, true); }
    }

    // The record is a link to itself, as in SavedLoginOutlivesRefusedReadsTests: every open of it is refused.
    [Fact(Timeout = 60_000)]
    public async Task ABaselineThatCannotBeReadIsKeptAndCostsOnlyItsGameAsync()
    {
        if (OperatingSystem.IsWindows()) return;

        using var harness = new ConcurrentPrefillTests.ManagerHarness();
        harness.ManifestReply.TrySetResult(ConcurrentPrefillTests.OneChunkManifest());
        uint refusedDepot = harness.AddGame(4100).Depots[0].DepotId;
        harness.AddGame(4200);
        harness.Baselines.Commit(new[] { CreateManifest(refusedDepot, 1, ("old", 10)) }, AppConfig.DefaultCacheGeneration);
        string root = (string)DaemonReliabilityTests.PrivateField(harness.Baselines, "_root").GetValue(harness.Baselines)!;
        string record = Path.Combine(root, AppConfig.DefaultCacheGeneration, $"{refusedDepot}.bin");
        File.Move(record, record + ".moved");
        File.CreateSymbolicLink(record, record);

        IOException refused = Assert.ThrowsAny<IOException>(() => harness.Baselines.Get(refusedDepot, AppConfig.DefaultCacheGeneration));
        Assert.Contains(record, refused.Message, StringComparison.Ordinal);
        Assert.Equal(record, new FileInfo(record).LinkTarget);

        StatusData status = await harness.StatusAsync();
        CommandRequest run = harness.PrefillRequest(status, 4100);
        run.Parameters!["appIds"] = "[4100,4200]";
        Assert.True((await ConcurrentPrefillTests.InvokeAsync(harness.Commands, run)).Success);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(20));

        var page = Assert.IsType<PrefillPage>((await ConcurrentPrefillTests.InvokeAsync(harness.Commands, new CommandRequest
        {
            Type = "get-operation",
            Parameters = new() { ["operationId"] = run.Id, ["daemonInstanceId"] = status.DaemonInstanceId! }
        })).Data);
        Assert.Equal("4100 failed; 4200 completed",
            string.Join("; ", page.Items.OrderBy(item => item.AppId, StringComparer.Ordinal).Select(item => $"{item.AppId} {item.Result}")));
        Assert.Equal(record, new FileInfo(record).LinkTarget);
    }

    private static string TemporaryDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), "steam-incremental-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    internal static Manifest CreateManifest(uint depotId, ulong manifestId, params (string Id, uint Length)[] chunks)
    {
        var manifest = (Manifest)Activator.CreateInstance(typeof(Manifest), nonPublic: true)!;
        typeof(Manifest).GetProperty(nameof(Manifest.Id))!.SetValue(manifest, manifestId);
        typeof(Manifest).GetProperty(nameof(Manifest.DepotId))!.SetValue(manifest, depotId);
        var file = (FileData)Activator.CreateInstance(typeof(FileData), nonPublic: true)!;
        file.Chunks.AddRange(chunks.Select(chunk => new ChunkData(chunk.Id, chunk.Length)));
        manifest.Files.Add(file);
        return manifest;
    }
}
