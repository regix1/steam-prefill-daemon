using System.Runtime.CompilerServices;
using LancachePrefill.Common.SelectAppsTui;
using Spectre.Console.Testing;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class SelectedAppsFileTests
{
    // The socket server answers clients at the same time, so a status read can meet a save of the selection.
    [Fact]
    public async Task ConcurrentSavesAndReads_NeverSeeAPartialList()
    {
        string path = AppConfig.UserSelectedAppsPath;
        string? previous = File.Exists(path) ? await File.ReadAllTextAsync(path) : null;
        List<TuiAppInfo> first = Enumerable.Repeat("440", 2000).Select(id => new TuiAppInfo(id, id) { IsSelected = true }).ToList();
        List<TuiAppInfo> second = Enumerable.Repeat("570", 3000).Select(id => new TuiAppInfo(id, id) { IsSelected = true }).ToList();
        SteamManager manager = CreateManager();
        manager.SetAppsAsSelected(first);
        try
        {
            Task[] workers = Enumerable.Range(0, 8).Select(worker => Task.Run(() =>
            {
                for (int round = 0; round < 200; round++)
                {
                    if (worker % 2 == 0)
                    {
                        manager.SetAppsAsSelected(round % 2 == 0 ? second : first);
                        continue;
                    }

                    List<string> read = manager.LoadPreviouslySelectedApps().Select(id => id.ToString()).ToList();
                    Assert.True(read.SequenceEqual(first.Select(app => app.AppId)) || read.SequenceEqual(second.Select(app => app.AppId)),
                        $"A read returned {read.Count} apps, which matches neither saved list.");
                }
            })).ToArray();

            await Task.WhenAll(workers);
        }
        finally
        {
            if (previous == null)
            {
                File.Delete(path);
            }
            else
            {
                await File.WriteAllTextAsync(path, previous);
            }
        }
    }

    [Fact]
    public async Task FailedSave_LeavesNoTempFile()
    {
        string path = AppConfig.UserSelectedAppsPath;
        string? previous = File.Exists(path) ? await File.ReadAllTextAsync(path) : null;
        File.Delete(path);
        // A folder in the file's place fails the rename without touching file permissions.
        Directory.CreateDirectory(path);
        try
        {
            Assert.ThrowsAny<IOException>(() => CreateManager().SetAppsAsSelected(new List<TuiAppInfo> { new TuiAppInfo("440", "440") { IsSelected = true } }));
            Assert.False(File.Exists(path + ".tmp"));
        }
        finally
        {
            Directory.Delete(path);
            if (previous != null)
            {
                await File.WriteAllTextAsync(path, previous);
            }
        }
    }

    // A folder linked to itself makes every read below it fail with an IOException instead of missing-file errors.
    [Fact]
    public void SavedPickListInARefusedFolder_FailsWithIOException()
    {
        if (System.OperatingSystem.IsWindows())
        {
            return;
        }

        string folder = Path.Combine(Path.GetTempPath(), "steam-refused-selected-" + Guid.NewGuid().ToString("N"));
        Directory.CreateSymbolicLink(folder, folder);
        try
        {
            IOException refused = Assert.ThrowsAny<IOException>(() =>
                CreateManager().LoadPreviouslySelectedApps(Path.Combine(folder, "selectedAppsToPrefill.json")));
            Assert.False(refused is FileNotFoundException or DirectoryNotFoundException,
                $"Expected a non-missing IOException, got {refused.GetType().Name}: {refused.Message}");
        }
        finally
        {
            File.Delete(folder);
        }
    }

    [Fact]
    public void SavedPickListInAMissingFolder_ReturnsEmptyList()
    {
        string folder = Path.Combine(Path.GetTempPath(), "steam-missing-selected-" + Guid.NewGuid().ToString("N"));
        List<uint> selected = CreateManager().LoadPreviouslySelectedApps(Path.Combine(folder, "selectedAppsToPrefill.json"));
        Assert.Empty(selected);
    }

    // Saving and reading the selection use only the console and the fixed file path.
    private static SteamManager CreateManager()
    {
        var manager = (SteamManager)RuntimeHelpers.GetUninitializedObject(typeof(SteamManager));
        typeof(SteamManager).GetField("_ansiConsole", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(manager, new TestConsole());
        return manager;
    }
}
