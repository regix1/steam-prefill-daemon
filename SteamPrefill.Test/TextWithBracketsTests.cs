using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

// The console and the log file read square brackets as formatting and throw on text that is not a known style.
[Collection("SteamAccountFile")]
public sealed class TextWithBracketsTests
{
    private const uint GameId = 4900;
    private const uint OtherGameId = 4910;

    [Fact(Timeout = 60_000)]
    public async Task DownloadFailureTextWithBrackets_LeavesTheNextGameRunning()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        harness.Pics!.AddGame(GameId);
        harness.Pics.AddGame(OtherGameId);
        string successPath = Path.Combine(Path.GetTempPath(), "steam-success-" + Guid.NewGuid().ToString("N") + ".json");
        var replaceCalls = 0;
        var console = new TestConsole();
        var manifests = new ManifestHandler(console, harness.Pool, _ => Task.FromResult(1UL), (_, _, _) => Task.FromResult(OneChunkManifest()));
        var depots = new DepotHandler(harness.Session, harness.Catalog, manifests, successPath, (source, destination) =>
        {
            if (Interlocked.Increment(ref replaceCalls) == 1) throw new IOException("Could not write [x] to disk [y");
            File.Move(source, destination, true);
        }, harness.Baselines);
        var manager = new SteamManager(console, new DownloadArguments(), harness.Session, cdnPool: harness.Pool,
            appInfoHandler: harness.Catalog, depotHandler: depots,
            download: sink => new DownloadHandler(console, harness.Pool, harness.Chunks, "cache.invalid", sink));
        var results = new List<(uint AppId, AppDownloadResult Result)>();
        var progress = new CallbackProgress();
        progress.AppCompleted += (app, result) => results.Add((app.AppId, result));

        try
        {
            Exception? failure = await Record.ExceptionAsync(() => manager.DownloadMultipleAppsAsync(
                false, false, null, false, progress: progress, appIds: new List<uint> { GameId, OtherGameId }));

            Assert.True(failure == null, $"one failed game ended the whole run: {failure?.GetType().Name}: {failure?.Message}");
            Assert.Equal(new[] { (GameId, AppDownloadResult.Failed), (OtherGameId, AppDownloadResult.Success) }, results);
        }
        finally
        {
            File.Delete(successPath);
        }
    }

    [Fact(Timeout = 60_000)]
    public async Task EstimateFailureTextWithBrackets_CostsOnlyThatGameItsSize()
    {
        using var harness = new ManagerHarness(steamCatalog: true,
            manifestDownload: _ => Task.FromException<DepotManifest>(new SteamConnectionException("no route to [::1]:443")));
        harness.Pics!.AddGame(GameId);

        List<AppStatus>? statuses = null;
        Exception? failure = await Record.ExceptionAsync(async () =>
            statuses = await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { GameId }));

        Assert.True(failure == null, $"one game without a size ended the estimate: {failure?.GetType().Name}: {failure?.Message}");
        Assert.Equal("size-failed", Assert.Single(statuses!).UnavailableReasonCode);
    }

    [Fact(Timeout = 60_000)]
    public async Task DepotNameWithBrackets_IsTriedAgainAfterATimeout()
    {
        var downloads = 0;
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Interlocked.Increment(ref downloads) == 1
            ? Task.FromException<DepotManifest>(new TimeoutException())
            : Task.FromResult(OneChunkManifest()));
        KeyValue game = UnknownAppValuesTests.BuildGameKeyValues("Game", GameId + 1, osList: "windows", language: "english");
        game["depots"].Children.Single().Children.Add(new KeyValue("name", "[Shared] Content"));
        harness.Pics!.AddApp(GameId, game);

        AppStatus status = Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { GameId }));

        Assert.True(status.UnavailableReasonCode == null && downloads == 2,
            $"the timed-out manifest was asked for {downloads} times and the estimate answered {status.UnavailableReasonCode}");
    }

    [Fact]
    public void SteamDebugTextWithBrackets_IsPrintedAsItCame()
    {
        var console = new TestConsole();
        console.Profile.Width = 200;

        Exception? failure = Record.Exception(() =>
            new SteamKitDebugListener(console).WriteLine("[CMClient]", "Connecting to Unspecified/cm1.steamserver.net via [::1]:27017"));

        Assert.True(failure == null, $"printing the text failed with {failure?.GetType().Name}: {failure?.Message}");
        Assert.Contains("[CMClient]: Connecting to cm1.steamserver.net via [::1]:27017", console.Output, StringComparison.Ordinal);
    }
}
