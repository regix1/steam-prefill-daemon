using System.Text.Json;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// The container cannot read its list of finished games. That stops no sign-in and no download, and the list is never
/// replaced by a new one that lacks its entries. The unreadable list is a link to itself, as in
/// <see cref="SavedLoginOutlivesRefusedReadsTests"/>, and the real file stands beside it.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class UnreadableDownloadListTests
{
    // A sign-in makes the manager with its handlers before it sends anything to Steam.
    [Fact]
    public void ASignInDoesNotNeedTheList()
    {
        if (OperatingSystem.IsWindows()) return;

        using var emptyConfig = new SavedLoginOutlivesRefusedReadsTests();
        string path = AppConfig.SuccessfullyDownloadedDepotsPath;
        File.WriteAllText(path, "{\"101\":[1]}");
        RefuseTheList(path);
        using var session = new Steam3Session(new TestConsole());

        _ = new SteamManager(new TestConsole(), new DownloadArguments(), session);

        OpenTheList(path);
        Assert.Equal("{\"101\":[1]}", File.ReadAllText(path));
    }

    [Fact(Timeout = 60_000)]
    public async Task TwoRunsDownloadTheirGamesNameTheListOnceEachAndNeverReplaceItAsync()
    {
        if (OperatingSystem.IsWindows()) return;

        using var harness = new ConcurrentPrefillTests.ManagerHarness();
        AppInfo small = harness.AddGame(5200);
        AppInfo large = harness.AddGame(5300);
        // Every depot of a run asks the list.
        large.Depots.Add(new DepotInfo(new KeyValue("5302"), 5300) { ManifestId = (ulong)Random.Shared.NextInt64(2, long.MaxValue) });
        harness.Session.LicenseManager._userLicenses.OwnedDepotIds.Add(5302);
        var handler = (DepotHandler)DaemonReliabilityTests.PrivateField(harness.Manager, "_depotHandler").GetValue(harness.Manager)!;
        string path = (string)DaemonReliabilityTests.PrivateField(handler, "_successPath").GetValue(handler)!;
        DaemonReliabilityTests.PrivateField(handler, "_ansiConsole")
            .SetValue(handler, new ApiConsoleAdapter(new StaticAuthProvider("test", "test"), NullProgress.Instance));
        File.WriteAllText(path, "{\"101\":[1]}");
        byte[] before = File.ReadAllBytes(path);
        RefuseTheList(path);

        StatusData status = await harness.StatusAsync();
        CommandRequest[] runs = [harness.PrefillRequest(status, 5200), harness.PrefillRequest(status, 5300)];
        var ended = new List<PrefillPage>();
        string? previousLogFile = FileLogger.LogFilePath;
        string logFile = Path.Combine(Path.GetDirectoryName(path)!, "app.log");
        FileLogger.LogFilePath = logFile;
        try
        {
            foreach (CommandRequest run in runs)
            {
                CommandResponse accepted = await ConcurrentPrefillTests.InvokeAsync(harness.Commands, run);
                Assert.True(accepted.Success, accepted.Error);
            }
            // One run waits for its manifest and the other for its turn to ask, so none has read the list yet.
            await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(2, harness.Owner.GetActiveOperations().Count);
            harness.ManifestReply.TrySetResult(ConcurrentPrefillTests.OneChunkManifest());
            foreach (CommandRequest run in runs) { ended.Add(await harness.EndRunAsync(run)); }
        }
        finally { FileLogger.LogFilePath = previousLogFile; }

        Assert.All(ended, run => Assert.Equal("failed", Assert.Single(run.Items).Result));
        Assert.Equal(3, harness.Chunks.Requests);
        Assert.Equal(2, File.ReadAllLines(logFile).Count(line => line.Contains("Failed to read the list of downloaded games: ", StringComparison.Ordinal)
            && line.Contains(path, StringComparison.Ordinal)));

        OpenTheList(path);
        Assert.Equal(before, File.ReadAllBytes(path));

        CommandRequest again = harness.PrefillRequest(status, 5200);
        CommandResponse repeated = await ConcurrentPrefillTests.InvokeAsync(harness.Commands, again);
        Assert.True(repeated.Success, repeated.Error);
        PrefillPage completed = await harness.EndRunAsync(again);

        Assert.Equal("completed", Assert.Single(completed.Items).Result);
        Dictionary<uint, ulong[]> list = JsonSerializer.Deserialize<Dictionary<uint, ulong[]>>(File.ReadAllText(path))!;
        Assert.Equal([101U, 5201U], list.Keys.Order());
        Assert.Equal([1UL], list[101]);
        Assert.Equal([small.Depots[0].ManifestId!.Value], list[5201]);
    }

    private static void RefuseTheList(string path)
    {
        File.Move(path, path + ".moved");
        File.CreateSymbolicLink(path, path);
    }

    // The link stands for the list, so a daemon that replaced the link replaced the list.
    private static void OpenTheList(string path)
    {
        Assert.NotNull(new FileInfo(path).LinkTarget);
        File.Delete(path);
        File.Move(path + ".moved", path);
    }
}
