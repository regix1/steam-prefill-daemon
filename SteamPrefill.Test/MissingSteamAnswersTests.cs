using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.GameNamesAndMissingAnswersTests;
using Product = SteamKit2.SteamApps.PICSProductInfoCallback.PICSProductInfo;
using ProductAnswer = SteamKit2.AsyncJobMultiple<SteamKit2.SteamApps.PICSProductInfoCallback>.ResultSet;

namespace SteamPrefill.Test;

// Steam can leave an app out, send a broken file or stay silent, and none of that may pass for a finished answer.
[Collection("SteamAccountFile")]
public sealed class MissingSteamAnswersTests
{
    private const uint Game = 100_010;
    private const uint OtherGame = 100_020;
    private const uint GameWithDlc = 200_000;
    private const uint Dlc = 200_010;
    private const uint GameWithBorrowedDepot = 300_000;
    private const uint LendingTool = 300_010;
    private const uint ToolOfOthers = 600_000;

    // A refresh stores its apps once it has read their DLC, so until then the older copy is the loaded one.
    [Fact(Timeout = 60_000)]
    public async Task UpdateLeftOutOfOneRefresh_IsNotReplacedByTheOldVersionWhileAnotherRefreshReadsIt()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        harness.Pics!.AddGame(Game);
        harness.Pics.AddGameWithDlc(GameWithDlc, Dlc);
        await harness.Manager.GetAllAvailableAppsAsync();
        ulong? oldManifest = harness.Catalog.LoadedAppInfos[Game].Depots.Single().ManifestId;
        harness.Pics.AddGame(Game);
        harness.Pics.OmitAppId = Game;
        harness.Catalog.StartLoad([]);
        await harness.Catalog.RefreshAppsAsync(new List<uint> { Game }, CancellationToken.None);

        harness.Pics.OmitAppId = null;
        harness.Pics.HoldWhenRequested(Dlc);
        Task otherRefresh = RefreshInAnotherLoadAsync(harness, Game, GameWithDlc);
        await harness.Pics.Held.Task;
        AppInfo listed = Assert.Single(await harness.Catalog.GetAvailableGamesByIdAsync(new List<uint> { Game }));
        harness.Pics.Release.TrySetResult();
        await otherRefresh;

        Assert.True(listed.Depots.All(depot => depot.ManifestId != oldManifest),
            $"Steam left the update of game {Game} out, and the list holds its old manifest {oldManifest}.");
        Assert.Equal("App 100010", listed.Name);
    }

    // The load that this method starts ends with it, so the caller goes on with its own.
    private static async Task RefreshInAnotherLoadAsync(ManagerHarness harness, params uint[] games)
    {
        harness.Catalog.StartLoad([]);
        await harness.Catalog.RefreshAppsAsync(games.ToList(), CancellationToken.None);
    }

    // A list of popular games also holds games the account does not own, and it waits for their details.
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GameLeftOutOfARefresh_StaysInTheListWhenAnotherRefreshReadsItMeanwhile(bool olderVersionRead)
    {
        using var steam = new SteamWithFiles(fullTexts: int.MaxValue) { HeldFile = OtherGame };
        steam.Harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(OtherGame);
        ulong? oldManifest = null;
        if (olderVersionRead)
        {
            await RefreshInAnotherLoadAsync(steam.Harness, Game);
            oldManifest = steam.Harness.Catalog.LoadedAppInfos[Game].Depots.Single().ManifestId;
            steam.Harness.Pics!.AddGame(Game);
        }
        steam.Harness.Pics!.OmitAppId = Game;
        steam.Harness.Catalog.StartLoad([]);
        await steam.Harness.Catalog.RefreshAppsAsync(new List<uint> { Game }, CancellationToken.None);

        steam.Harness.Pics.OmitAppId = null;
        Task<List<AppInfo>> list = steam.Harness.Catalog.GetAvailableGamesByIdAsync([Game, OtherGame]);
        await Task.WhenAny(steam.Held.Task, list);
        await RefreshInAnotherLoadAsync(steam.Harness, Game);
        bool listWaited = !list.IsCompleted;
        steam.Release.TrySetResult();

        List<AppInfo> games = await list;
        Assert.True(games.Count == 1 && games[0].AppId == Game,
            $"Steam left owned game {Game} out of the first refresh, and the list holds {games.Count} games without a word about it.");
        Assert.True(games[0].Depots.All(depot => depot.ManifestId != oldManifest),
            $"Steam left the update of game {Game} out, and the list holds its old manifest {oldManifest}.");
        Assert.True(listWaited, "The list was finished before the other refresh, so the test did not reach its case.");
    }

    // Each request waits for the web address by itself, so one request for each game would add up on a silent address
    // until the run counts as stalled.
    [Fact(Timeout = 60_000)]
    public async Task GamesOfOthers_AreAskedForInOneRequest()
    {
        uint[] gamesOfOthers = Enumerable.Range(1, 10).Select(index => 500_000 + (uint)index * 10).ToArray();
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGame(Game);
        foreach (uint game in gamesOfOthers)
        {
            harness.Pics.AddGame(game);
            harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(game);
        }

        RunSnapshot run = (await GameNamesAndMissingAnswersTests.PrefillAsync(harness, [Game, .. gamesOfOthers])).Operation;

        int requests = harness.Pics.TokenRequests.Count(request => request.Intersect(gamesOfOthers).Any());
        Assert.True(requests == 1 && run is { State: "completed", CompletedApps: 1 },
            $"The run holds {gamesOfOthers.Length} games the account does not own and asked for them in {requests} requests. It ended as {run.State} with {run.CompletedApps} completed games.");
    }

    // The app that lends a depot belongs to others, so the run waits for its details while it filters the depots.
    [Fact(Timeout = 60_000)]
    public async Task DlcReadWhileARunFiltersItsDepots_IsNotLeftOutOfACompletedGame()
    {
        using var steam = new SteamWithFiles(fullTexts: int.MaxValue) { HeldFile = ToolOfOthers };
        AddGameWithADepotOfOthers(steam.Harness);

        steam.Harness.Pics!.OmitAppId = Dlc;
        Task<PrefillPage> run = GameNamesAndMissingAnswersTests.PrefillAsync(steam.Harness, GameWithDlc);
        await Task.WhenAny(steam.Held.Task, run);
        steam.Harness.Pics.OmitAppId = null;
        await steam.Harness.Manager.GetAllAvailableAppsAsync();
        steam.Release.TrySetResult();
        RunSnapshot end = (await run).Operation;

        Assert.True(end is { State: "failed", FailedApps: 1 },
            $"The run could not read DLC {Dlc} of game {GameWithDlc}, and the picker read it while the run filtered the depots. The run ended as {end.State} with {end.CompletedApps} completed games.");
    }

    // No load asks for the app of others that lends a depot.  The depot filter does, and it leaves the depot out while
    // the details of that app are missing.
    [Theory(Timeout = 60_000)]
    [InlineData(CatalogReader.Estimate, "size-failed", "")]
    [InlineData(CatalogReader.CacheCheck, "Unknown", "Outdated")]
    [InlineData(CatalogReader.Prefill, "failed", "completed")]
    public async Task DepotLentByAnUnreadAppOfOthers_CountsAsMissingUntilThatAppIsRead(CatalogReader reader, string whileUnread, string onceRead)
    {
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        AddGameWithADepotOfOthers(harness);

        harness.Pics!.OmitAppId = ToolOfOthers;
        string first = await AnswerAsync();
        harness.Pics.OmitAppId = null;
        string next = await AnswerAsync();

        Assert.Equal((whileUnread, onceRead), (first, next));

        async Task<string> AnswerAsync() => reader switch
        {
            CatalogReader.Estimate => Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { GameWithDlc })).UnavailableReasonCode ?? "",
            CatalogReader.CacheCheck => $"{Assert.Single((await harness.Manager.CheckCacheStatusAsync(
                new List<CachedDepotInput>(),
                appIds: new List<uint> { GameWithDlc },
                scope: new List<CacheAppScope> { new() { AppId = GameWithDlc, Authority = CacheAuthority.Empty } },
                version: 2)).Apps).Outcome}",
            _ => (await GameNamesAndMissingAnswersTests.PrefillAsync(harness, GameWithDlc)).Operation.State
        };
    }

    // A depot of the owned DLC has its own manifest and comes from an app the account does not own.
    private static void AddGameWithADepotOfOthers(ManagerHarness harness)
    {
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues("Game", GameWithDlc + 1, osList: "windows", language: "english");
        details["common"].Children.Add(new KeyValue("listofdlc", $"{Dlc}"));
        details["depots"].Children.Add(new KeyValue($"{ToolOfOthers + 1}")
        {
            Children =
            {
                new KeyValue("depotfromapp", $"{ToolOfOthers}"),
                new KeyValue("dlcappid", $"{Dlc}"),
                new KeyValue("manifests") { Children = { new KeyValue("public") { Children = { new KeyValue("gid", "88") } } } }
            }
        });
        harness.Pics!.AddGameWithDlc(GameWithDlc, Dlc);
        harness.Pics.AddApp(GameWithDlc, details);
        harness.Pics.AddGame(ToolOfOthers);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(ToolOfOthers);
    }

    [Theory(Timeout = 60_000)]
    [InlineData(Dlc)]
    [InlineData(LendingTool)]
    public async Task Run_CompletesWhenTheAppSteamLeftOutIsNotNeededForItsGame(uint leftOut)
    {
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues("Game", Game + 1, osList: "windows", language: "english");
        // The account does not own the app that lends this depot, so the depot is never part of a download.
        details["depots"].Children.Add(new KeyValue($"{LendingTool + 1}") { Children = { new KeyValue("depotfromapp", $"{LendingTool}") } });
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddApp(Game, details);
        harness.Pics.AddGameWithDlc(GameWithDlc, Dlc);
        harness.Pics.OmitAppId = leftOut;
        await harness.Manager.GetAllAvailableAppsAsync();

        RunSnapshot run = (await GameNamesAndMissingAnswersTests.PrefillAsync(harness, Game)).Operation;

        Assert.True(run is { State: "completed", CompletedApps: 1 },
            $"Steam left out app {leftOut}, which game {Game} does not need, and the run ended as {run.State} with {run.FailedApps} failed games.");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(Game, Game)]
    [InlineData(Dlc, GameWithDlc)]
    [InlineData(LendingTool, GameWithBorrowedDepot)]
    public async Task RunThatMissesAnApp_FailsAndTheNextOneThatReadsItCompletes(uint leftOut, uint incompleteGame)
    {
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGame(Game);
        harness.Pics.AddGameWithDlc(GameWithDlc, Dlc);
        harness.Pics.AddGameWithSharedDepot(GameWithBorrowedDepot, LendingTool, LendingTool + 1);
        await harness.Manager.GetAllAvailableAppsAsync();

        harness.Pics.OmitAppId = leftOut;
        PrefillPage run = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, Game, GameWithDlc, GameWithBorrowedDepot);
        harness.Pics.OmitAppId = null;
        RunSnapshot next = (await GameNamesAndMissingAnswersTests.PrefillAsync(harness, Game, GameWithDlc, GameWithBorrowedDepot)).Operation;

        Assert.True(run.Operation is { State: "failed", CompletedApps: 2, FailedApps: 1 },
            $"Steam left out app {leftOut}, and the run ended as {run.Operation.State} with {run.Operation.CompletedApps} completed and {run.Operation.FailedApps} failed games.");
        PrefillItem failed = run.Items.Single(item => item.Result == "failed");
        Assert.Equal(($"{incompleteGame}", "game-details-unavailable"), (failed.AppId, failed.Reason));
        Assert.True(next is { State: "completed", FailedApps: 0, SkippedApps: 0 },
            $"Steam sent app {leftOut} again, and the next run ended as {next.State} with {next.FailedApps} failed games.");
    }

    // Every depot names the app that lends it, and a request for each of them would spend what Steam still sends.
    [Fact(Timeout = 60_000)]
    public async Task LendingAppSteamLeftOut_IsNotAskedForAgainForEachDepotItLends()
    {
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues("Game", Game + 1, osList: "windows", language: "english");
        foreach (uint depot in Enumerable.Range(1, 5).Select(index => LendingTool + (uint)index))
        {
            details["depots"].Children.Add(new KeyValue($"{depot}") { Children = { new KeyValue("depotfromapp", $"{LendingTool}") } });
        }
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddApp(Game, details);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.Add(LendingTool);

        RunSnapshot run = (await GameNamesAndMissingAnswersTests.PrefillAsync(harness, Game)).Operation;

        // The run asks once when it refreshes the game and once when it loads what is still missing.
        int asked = harness.Pics.TokenRequests.Count(request => request.Contains(LendingTool));
        Assert.True(asked == 2 && run.FailedApps == 1,
            $"Steam left out app {LendingTool}, which lends 5 depots to game {Game}. The daemon asked for it {asked} times, and the run ended with {run.FailedApps} failed games.");
    }

    // A run beside a refresh takes a game as the refresh stored it, so its DLC depots are there from the first moment.
    [Fact(Timeout = 60_000)]
    public async Task DlcReadByALaterRefresh_IsPartOfTheGameThatRefreshStores()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        harness.Pics!.AddGameWithDlc(GameWithDlc, Dlc);
        harness.Pics.OmitAppId = Dlc;
        await harness.Catalog.RefreshAppsAsync(new List<uint> { GameWithDlc }, CancellationToken.None);

        harness.Pics.OmitAppId = null;
        await harness.Catalog.RefreshAppsAsync(new List<uint> { GameWithDlc }, CancellationToken.None);

        Assert.Equal(new[] { GameWithDlc + 1, Dlc + 1 },
            harness.Catalog.LoadedAppInfos[GameWithDlc].Depots.Select(depot => depot.DepotId).Order());
    }

    // A run, an estimate and a cache check read their apps again each time, so an unchanged text is kept until Clear Temp.
    [Fact(Timeout = 60_000)]
    public async Task UnchangedDetails_AreDownloadedOnceUntilTheCacheIsCleared()
    {
        using var steam = new SteamWithFiles(fullTexts: 0);
        List<uint> games = new() { Game, OtherGame };

        await steam.Harness.Catalog.RefreshAppsAsync(games, CancellationToken.None);
        int first = steam.Downloads;
        await steam.Harness.Catalog.RefreshAppsAsync(games, CancellationToken.None);
        int again = steam.Downloads - first;
        Assert.True((await steam.Harness.ClearCacheAsync()).Success);
        await steam.Harness.Catalog.RefreshAppsAsync(games, CancellationToken.None);
        int afterTheClear = steam.Downloads - first - again;

        Assert.Equal((2, 0, 2), (first, again, afterTheClear));
        Assert.All(games, game => Assert.Single(steam.Harness.Catalog.LoadedAppInfos[game].Depots));
    }

    // Steam still sends one text in full, which is for the game whose file cannot be used.  A silent address sends no
    // file at all, so both games need a full text then.
    [Theory(Timeout = 60_000)]
    [InlineData("holds another text", 1)]
    [InlineData("is cut off", 1)]
    [InlineData("is a web page", 1)]
    [InlineData("never arrives", 2)]
    public async Task GameWhoseFileCannotBeUsed_IsReadFromAFullRequest(string fault, int fullTexts)
    {
        using var steam = new SteamWithFiles(fullTexts) { FileFault = fault };

        List<AppInfo> games = await steam.Harness.Manager.GetAllAvailableAppsAsync();

        string found = string.Join(", ", games.Select(game => $"{game.Name} with {game.Depots.Count} depots"));
        Assert.True(found == $"App {Game} with 1 depots, App {OtherGame} with 1 depots",
            $"The file of game {OtherGame} {fault}, and the list holds [{found}].");
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable, "")]
    [InlineData(HttpStatusCode.OK, "{\"response\":{}}")]
    [InlineData(HttpStatusCode.OK, "<html></html>")]
    public async Task PopularGamesThatCannotBeRead_AreNotAnEmptyList(HttpStatusCode status, string body)
    {
        SteamConnectionException failure = await Assert.ThrowsAsync<SteamConnectionException>(() => PopularGamesAsync(status, body));

        Assert.Equal("game-details-unavailable", failure.ErrorCode);
    }

    [Fact]
    public async Task PopularGames_AreReadInTheOrderOfTheirRank()
    {
        List<MostPlayedGame> games = await PopularGamesAsync(HttpStatusCode.OK,
            "{\"response\":{\"ranks\":[{\"rank\":3,\"appid\":30},{\"rank\":1,\"appid\":10},{\"rank\":2,\"appid\":20}]}}");

        Assert.Equal(new uint[] { 10, 20, 30 }, games.Select(game => game.AppId));
    }

    private static async Task<List<MostPlayedGame>> PopularGamesAsync(HttpStatusCode status, string body)
    {
        using var client = new HttpClient(new CdnAuthorizationTests.CallbackHandler(
            _ => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) })));
        return await SteamChartsService.MostPlayedByDailyPlayersAsync(new TestConsole(), client, CancellationToken.None);
    }

    // Steam names the hash and the web host of both games, the host sends the texts, and a full request brings no more
    // than fullTexts of them.
    private sealed class SteamWithFiles : IDisposable
    {
        private readonly ConcurrentDictionary<string, byte[]> _files = new();
        private readonly HttpClient _web;
        private int _fullTexts;
        private int _downloads;

        internal SteamWithFiles(int fullTexts)
        {
            _fullTexts = fullTexts;
            Harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
            Harness.Pics!.AddGame(Game);
            Harness.Pics.AddGame(OtherGame);
            _web = new HttpClient(new CdnAuthorizationTests.CallbackHandler(SendFileAsync));
            Replace("_requestProductsAsync", (List<SteamApps.PICSRequest> requests) => AnswerAsync(requests, hashesOnly: false));
            Replace("_requestHashesAsync", (List<SteamApps.PICSRequest> requests) => AnswerAsync(requests, hashesOnly: true));
            Replace("_detailsClient", _web);
        }

        internal ManagerHarness Harness { get; }
        internal int Downloads => Volatile.Read(ref _downloads);
        // What is wrong with the file of the second game, or with the whole address when nothing arrives.
        internal string? FileFault { get; init; }
        // The app whose file waits for Release, which leaves Steam itself free for other loads.
        internal uint? HeldFile { get; init; }
        internal TaskCompletionSource Held { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private void Replace(string field, object value) =>
            DaemonReliabilityTests.PrivateField(Harness.Catalog, field)?.SetValue(Harness.Catalog, value);

        private async Task<ProductAnswer> AnswerAsync(List<SteamApps.PICSRequest> requests, bool hashesOnly)
        {
            ProductAnswer answer = await Harness.Pics!.ProductsAsync(requests);
            foreach (Product app in answer.Results!.Single().Apps.Values)
            {
                using var text = new MemoryStream();
                app.KeyValues.SaveToStream(text, asBinary: false);
                byte[] hash = SHA1.HashData(text.ToArray());
                // The hash leaves out the zero byte that ends each file.
                text.WriteByte(0);
                _files[$"/appinfo/{app.ID}/sha/{Convert.ToHexString(hash).ToLowerInvariant()}.txt.gz"] = Zip(text.ToArray());
                typeof(Product).GetProperty(nameof(Product.SHAHash))!.SetValue(app, hash);
                typeof(Product).GetField("HttpHost", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(app, "details.invalid");
                typeof(Product).GetProperty(nameof(Product.UseHttp))!.SetValue(app, true);
                if (hashesOnly || _fullTexts-- <= 0)
                {
                    typeof(Product).GetProperty(nameof(Product.KeyValues))!.SetValue(app, new KeyValue());
                }
            }
            return answer;
        }

        private async Task<HttpResponseMessage> SendFileAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _downloads);
            Uri address = request.RequestUri!;
            // A cache on the network stores and counts what it can read, so the files come over https only.
            if (address.Scheme != Uri.UriSchemeHttps)
            {
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }
            if (FileFault == "never arrives")
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            if (address.Segments[2] == $"{HeldFile}/")
            {
                Held.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
            }
            byte[] file = _files[address.AbsolutePath];
            if (address.Segments[2] == $"{OtherGame}/")
            {
                file = FileFault switch
                {
                    "holds another text" => Zip(Encoding.UTF8.GetBytes("\"appinfo\"\n{\n}\n\0")),
                    "is cut off" => file[..^20],
                    "is a web page" => Encoding.UTF8.GetBytes("<html></html>"),
                    _ => file
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(file) };
        }

        private static byte[] Zip(byte[] text)
        {
            using var zipped = new MemoryStream();
            using (var gzip = new GZipStream(zipped, CompressionMode.Compress, leaveOpen: true))
            {
                gzip.Write(text);
            }
            return zipped.ToArray();
        }

        public void Dispose()
        {
            Harness.Dispose();
            _web.Dispose();
        }
    }
}
