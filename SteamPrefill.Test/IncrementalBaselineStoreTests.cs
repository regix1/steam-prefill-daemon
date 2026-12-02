using SteamPrefill.Handlers;
using SteamPrefill.Models;
using Xunit;

namespace SteamPrefill.Test;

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
