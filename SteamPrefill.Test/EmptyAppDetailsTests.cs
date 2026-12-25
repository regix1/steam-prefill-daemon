using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Text.Json;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using ProductAnswer = SteamKit2.AsyncJobMultiple<SteamKit2.SteamApps.PICSProductInfoCallback>.ResultSet;

namespace SteamPrefill.Test;

// Steam sends an account the details of a few hundred apps in a short time and answers the rest with an empty text.
// Every option has to find those games anyway, and none may end as a success while it leaves one out.
[Collection("SteamAccountFile")]
public sealed class EmptyAppDetailsTests
{
    private const uint EarlyAccessGame = 1422450;
    private const uint GameWithDlc = 200_000;
    private const uint Dlc = 200_010;
    private const uint GameWithBorrowedDepot = 300_000;
    private const uint LendingTool = 300_010;
    private const uint BorrowedDepot = 300_011;
    private static readonly uint[] PlainGames = Enumerable.Range(1, 22).Select(index => (uint)(100_000 + index * 10)).ToArray();
    private static readonly uint[] AllGames = [.. PlainGames, GameWithDlc, GameWithBorrowedDepot, EarlyAccessGame];
    private static readonly uint[] ChosenGames = [PlainGames[0], GameWithDlc, GameWithBorrowedDepot, EarlyAccessGame];

    [Fact(Timeout = 60_000)]
    public async Task Picker_ListsEveryOwnedGame()
    {
        using var steam = new LimitedSteam { FullTexts = 2 };

        AssertListed(await steam.ListAsync(), AllGames);
    }

    [Fact(Timeout = 60_000)]
    public async Task Rescan_FindsTheGamesTheFirstListCouldNotRead()
    {
        using var steam = new LimitedSteam { FullTexts = 2, AddressAnswer = _ => null };
        await steam.ListAsync();
        steam.AddressAnswer = _ => HttpStatusCode.OK;

        AssertListed(await steam.ListAsync(), AllGames);
    }

    [Theory(Timeout = 60_000)]
    [InlineData("full")]
    [InlineData("incremental")]
    public async Task PrefillSelected_DownloadsEveryChosenGameWithItsDlcAndBorrowedDepot(string mode)
    {
        using var steam = new LimitedSteam();

        PrefillPage run = await steam.Harness.RunAsync(("appIds", ManagerHarness.Json(ChosenGames)), ("mode", mode));

        AssertDownloaded(run, WithDepots(ChosenGames));
    }

    [Fact(Timeout = 60_000)]
    public async Task PrefillForOnePlatform_DownloadsThatPlatformsDepots()
    {
        const uint game = 400_000;
        using var steam = new LimitedSteam();
        steam.Harness.Pics!.AddApp(game, new KeyValue("appinfo")
        {
            Children =
            {
                new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "App 400000") } },
                new KeyValue("depots") { Children = { Depot(game + 1, "windows"), Depot(game + 2, "linux") } }
            }
        });

        PrefillPage run = await steam.Harness.RunAsync(("appIds", ManagerHarness.Json(game, EarlyAccessGame)), ("os", "linux"));

        AssertDownloaded(run, [$"{game}: {game + 2}", .. WithDepots(EarlyAccessGame)]);

        static KeyValue Depot(uint depotId, string system) => new(depotId.ToString(CultureInfo.InvariantCulture))
        {
            Children =
            {
                new KeyValue("config") { Children = { new KeyValue("oslist", system) } },
                new KeyValue("manifests") { Children = { new KeyValue("public") { Children = { new KeyValue("gid", "77") } } } }
            }
        };
    }

    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PrefillAll_DownloadsEveryOwnedGame(bool afterAFullPicker)
    {
        using var steam = new LimitedSteam();
        if (afterAFullPicker)
        {
            steam.FullTexts = int.MaxValue;
            AssertListed(await steam.ListAsync(), AllGames);
            steam.FullTexts = 0;
        }

        PrefillPage run = await steam.Harness.RunAsync(("all", "true"));

        AssertDownloaded(run, WithDepots(AllGames));
    }

    [Fact(Timeout = 60_000)]
    public async Task RecentPlayed_DownloadsTheGamesPlayedInTheLastTwoWeeks()
    {
        uint[] played = [PlainGames[3], PlainGames[4], EarlyAccessGame];
        using var steam = new LimitedSteam();
        steam.Play(played);

        AssertDownloaded(await steam.Harness.RunAsync(("recent", "true")), WithDepots(played));
    }

    [Fact(Timeout = 60_000)]
    public async Task RecentBought_DownloadsTheGamesBoughtInTheLastTwoWeeks()
    {
        uint[] bought = [PlainGames[5], PlainGames[6], EarlyAccessGame];
        using var steam = new LimitedSteam();
        steam.Buy(daysAgo: 1, bought);

        AssertDownloaded(await steam.Harness.RunAsync(("recently_purchased", "true")), WithDepots(bought));
    }

    // The page and the daemon's own log both say two weeks.
    [Fact(Timeout = 60_000)]
    public async Task RecentBought_LeavesOutAGameBoughtFifteenDaysAgo()
    {
        using var steam = new LimitedSteam { FullTexts = int.MaxValue };
        steam.Buy(daysAgo: 13, PlainGames[0]);
        steam.Buy(daysAgo: 15, PlainGames[1]);

        AssertDownloaded(await steam.Harness.RunAsync(("recently_purchased", "true")), WithDepots(PlainGames[0]));
    }

    [Fact(Timeout = 60_000)]
    public async Task TopGames_DownloadsTheOwnedOnesAndLeavesOutTheOthers()
    {
        const uint gameOfOthers = 500_000;
        uint[] owned = [EarlyAccessGame, PlainGames[7], GameWithDlc];
        using var steam = new LimitedSteam();
        steam.Harness.Pics!.AddGame(gameOfOthers);
        steam.GiveUp(gameOfOthers);
        uint[] ranked = [owned[0], gameOfOthers, owned[1], owned[2]];
        using var popular = new PopularGamesAddress("200 OK",
            $"{{\"response\":{{\"ranks\":[{string.Join(",", ranked.Select((game, index) => $"{{\"rank\":{index + 1},\"appid\":{game}}}"))}]}}}}");

        PrefillPage run = await steam.Harness.RunAsync(("top", "50"));

        Assert.True(popular.Asked, "The run did not ask for the popular games.");
        AssertDownloaded(run, WithDepots(owned));
    }

    [Theory(Timeout = 60_000)]
    [InlineData("recent", "recently_purchased")]
    [InlineData("recently_purchased", "recent")]
    public async Task TwoRunsAtOnce_DownloadEveryGameOfBoth(string first, string second)
    {
        uint[] played = [PlainGames[3], PlainGames[4], EarlyAccessGame];
        uint[] bought = [PlainGames[5], PlainGames[6], EarlyAccessGame];
        using var steam = new LimitedSteam { TextsBeforeHold = 1 };
        steam.Play(played);
        steam.Buy(daysAgo: 1, bought);

        CommandRequest firstRun = await steam.Harness.StartRunAsync((first, "true"));
        await Task.WhenAny(steam.Held.Task, steam.Harness.EndRunAsync(firstRun));
        CommandRequest secondRun = await steam.Harness.StartRunAsync((second, "true"));
        steam.Release.TrySetResult();
        PrefillPage[] runs = [await steam.Harness.EndRunAsync(firstRun), await steam.Harness.EndRunAsync(secondRun)];

        // A game both runs want is downloaded by one of them.
        AssertSame($"The two runs ended as {string.Join(" and ", runs.Select(run => run.Operation.State))}; their downloads",
            WithDepots(played.Union(bought).ToArray()), runs.SelectMany(Downloads).Distinct());
    }

    [Fact(Timeout = 60_000)]
    public async Task SizeEstimate_CountsEveryChosenGame()
    {
        using var steam = new LimitedSteam();

        List<AppStatus> sizes = await steam.Harness.Manager.GetSelectedAppsStatusAsync(ChosenGames.ToList());

        // Each depot holds one chunk of 3 bytes, and only the game with a DLC has two depots.
        AssertSame("The sizes of the size estimate", ChosenGames.Select(game => $"{game}: {(game == GameWithDlc ? 6 : 3)} bytes"),
            sizes.Select(size => $"{size.AppId}: {size.DownloadSize} bytes"));
    }

    [Fact(Timeout = 60_000)]
    public async Task CacheCheck_KnowsThatEveryCachedGameIsCurrent()
    {
        using var steam = new LimitedSteam();
        var cached = new List<CachedDepotInput>();
        foreach ((uint game, uint owner, uint depot) in new[]
        {
            (PlainGames[0], PlainGames[0], PlainGames[0] + 1),
            (GameWithDlc, GameWithDlc, GameWithDlc + 1),
            (GameWithDlc, Dlc, Dlc + 1),
            (GameWithBorrowedDepot, LendingTool, BorrowedDepot),
            (EarlyAccessGame, EarlyAccessGame, EarlyAccessGame + 1)
        })
        {
            cached.Add(new CachedDepotInput { AppId = game, DepotId = depot, ManifestId = await steam.Harness.Pics!.ManifestAsync(owner, depot) });
        }

        CacheStatusResult result = await steam.Harness.Manager.CheckCacheStatusAsync(
            cached,
            appIds: ChosenGames.ToList(),
            scope: ChosenGames.Select(game => new CacheAppScope { AppId = game, Authority = CacheAuthority.Snapshot }).ToList(),
            version: 2);

        AssertSame("The answers of the cache check", ChosenGames.Select(game => $"{game}: {CacheOutcome.Current}"),
            result.Apps.Select(app => $"{app.AppId}: {app.Outcome}"));
    }

    // For a few apps the web address has no text either, and a normal request for that app alone brings it.
    [Fact(Timeout = 60_000)]
    public async Task GameMissingAtItsAddress_IsListedAndDownloadedFromARequestOfItsOwn()
    {
        uint game = PlainGames[9];
        using var steam = new LimitedSteam
        {
            AnsweredAlone = game,
            AddressAnswer = appId => appId == game ? HttpStatusCode.NotFound : HttpStatusCode.OK
        };

        AssertListed(await steam.ListAsync(), AllGames);
        AssertDownloaded(await steam.Harness.RunAsync(("all", "true")), WithDepots(AllGames));
    }

    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Picker_ListsTheOtherGamesAndSaysSoWhenOneCouldNotBeRead(bool connectionBreaks)
    {
        uint game = PlainGames[1];
        using LimitedSteam steam = SteamThatHides(game, connectionBreaks);
        using var accountWithoutTheGame = new LimitedSteam { FullTexts = int.MaxValue };
        accountWithoutTheGame.GiveUp(game);

        CommandResponse list = await steam.ListAsync();
        CommandResponse complete = await accountWithoutTheGame.ListAsync();

        Assert.True(list.Success, list.Error);
        Assert.Empty(AllGames.Where(other => other != game).Except(Assert.IsType<List<OwnedGame>>(list.Data).Select(listed => listed.AppId)));
        Assert.True(JsonSerializer.Serialize(list) != JsonSerializer.Serialize(complete),
            $"Steam never sent the details of owned game {game}, and the picker's list is the complete list of an account without that game.");
    }

    [Theory(Timeout = 60_000)]
    [InlineData("appIds", false)]
    [InlineData("appIds", true)]
    [InlineData("all", false)]
    [InlineData("recent", false)]
    [InlineData("recently_purchased", false)]
    public async Task Run_FailsTheGameThatCouldNotBeReadAndDownloadsTheOthers(string option, bool connectionBreaks)
    {
        uint game = PlainGames[1];
        uint[] others = option == "all" ? AllGames.Where(other => other != game).ToArray() : [PlainGames[0]];
        using LimitedSteam steam = SteamThatHides(game, connectionBreaks);
        steam.Play(PlainGames[0], game);
        steam.Buy(daysAgo: 1, PlainGames[0], game);

        PrefillPage run = await steam.Harness.RunAsync((option, option == "appIds" ? ManagerHarness.Json(PlainGames[0], game) : "true"));

        PrefillItem item = run.Items.Single(item => item.AppId == $"{game}");
        Assert.True(run.Operation.State != "completed" && item is { Result: "failed", Reason: "game-details-unavailable" },
            $"Steam never sent the details of owned game {game}, but the run ended as {run.Operation.State} with {run.Operation.FailedApps} failed games and shows the game as {item.Result} ({item.Reason}).");
        AssertSame("The downloads beside the game that could not be read", WithDepots(others), Downloads(run));
    }

    // Steam sends the public part alone, which has no depots, to a request without the account's token.
    [Fact(Timeout = 60_000)]
    public async Task EarlyAccessGame_IsListedAndDownloadedWithItsFullDetails()
    {
        using var steam = new LimitedSteam();

        CommandResponse list = await steam.ListAsync();
        PrefillPage run = await steam.Harness.RunAsync(("appIds", ManagerHarness.Json(EarlyAccessGame)));

        Assert.True(list.Success, list.Error);
        string? listed = Assert.IsType<List<OwnedGame>>(list.Data).SingleOrDefault(game => game.AppId == EarlyAccessGame)?.Name;
        Assert.True(listed == "App 1422450", $"The picker's list shows the early access game {EarlyAccessGame} as '{listed}' and not with the name in its full details.");
        AssertDownloaded(run, WithDepots(EarlyAccessGame));
    }

    [Fact(Timeout = 60_000)]
    public async Task GameUpdatedAtSteam_IsReadAgain()
    {
        uint game = PlainGames[0];
        using var steam = new LimitedSteam();
        await steam.ListAsync();

        // The first update meets the details the list read, the second one those of a run.
        for (int update = 1; update <= 2; update++)
        {
            steam.Harness.Pics!.AddGame(game);
            PrefillPage run = await steam.Harness.RunAsync(("appIds", ManagerHarness.Json(game)));

            ulong current = await steam.Harness.Pics!.ManifestAsync(game, game + 1);
            ulong? downloaded = run.Items.Single().Depots?.Single().ManifestId;
            Assert.True(run.Operation.CompletedApps == 1 && downloaded == current,
                $"Update {update} gave the game manifest {current}; the run ended as {run.Operation.State} with {run.Operation.CompletedApps} games downloaded and manifest '{downloaded}'.");
        }
    }

    [Theory(Timeout = 60_000)]
    [InlineData(0)]
    [InlineData(3)]
    public async Task CancelWhileDetailsAreRead_EndsTheRunAsCanceled(int textsReadBefore)
    {
        using var steam = new LimitedSteam { TextsBeforeHold = textsReadBefore };
        CommandRequest run = await steam.Harness.StartRunAsync(("all", "true"));
        await Task.WhenAny(steam.Held.Task, steam.Harness.EndRunAsync(run));

        await InvokeAsync(steam.Harness.Commands, new CommandRequest { Type = "cancel-prefill", Parameters = ManagerHarness.ParametersFor(run) });
        PrefillPage page = await steam.Harness.EndRunAsync(run);

        Assert.True(page.Operation is { State: "canceled", CompletedApps: 0 },
            $"The run was canceled while it read the details of its games, but it ended as {page.Operation.State} with {page.Operation.SkippedApps} skipped games.");
    }

    private static LimitedSteam SteamThatHides(uint game, bool connectionBreaks) => new()
    {
        FullTexts = int.MaxValue,
        NeverSent = game,
        AddressAnswer = appId => appId != game ? HttpStatusCode.OK : connectionBreaks ? null : HttpStatusCode.NotFound
    };

    private static string[] WithDepots(params uint[] games) => games.Select(game => game switch
    {
        GameWithDlc => $"{game}: {game + 1}, {Dlc + 1}",
        GameWithBorrowedDepot => $"{game}: {BorrowedDepot}",
        _ => $"{game}: {game + 1}"
    }).ToArray();

    private static IEnumerable<string> Downloads(PrefillPage run) => run.Items
        .Where(item => item.Result == "completed")
        .Select(item => $"{item.AppId}: {string.Join(", ", item.Depots!.Select(depot => depot.DepotId).Order())}");

    private static void AssertListed(CommandResponse list, uint[] games)
    {
        Assert.True(list.Success, list.Error);
        AssertSame("The picker's list ended as a success; its games", games.Select(game => $"{game}"),
            Assert.IsType<List<OwnedGame>>(list.Data).Select(game => $"{game.AppId}"));
    }

    private static void AssertDownloaded(PrefillPage run, string[] gamesWithDepots)
    {
        AssertSame($"The run ended as {run.Operation.State} with {run.Operation.SkippedApps} skipped games; its downloads", gamesWithDepots, Downloads(run));
        Assert.Equal("completed", run.Operation.State);
    }

    private static void AssertSame(string what, IEnumerable<string> expected, IEnumerable<string> found)
    {
        string[] missing = expected.Except(found).ToArray();
        string[] extra = found.Except(expected).ToArray();
        Assert.True(missing.Length == 0 && extra.Length == 0,
            $"{what} leave out {missing.Length} of {expected.Count()} [{string.Join("; ", missing)}] and hold {extra.Length} that do not belong there [{string.Join("; ", extra)}].");
    }

    // One account's library on a Steam that sends FullTexts texts and answers every later normal request with an empty
    // text, its size and its hash.  A request for metadata only always gets size, hash and the web host's name, and
    // that host sends each text under its hash.
    private sealed class LimitedSteam : IDisposable
    {
        private const string WebHost = "clientconfig.akamai.steamstatic.com";
        private const ulong EarlyAccessToken = 7_000_000_001;
        private static readonly KeyValue PublicPart = new("appinfo")
        {
            Children =
            {
                new KeyValue("public_only", "1"),
                new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "Public part") } }
            }
        };
        // Each text Steam has named so far.
        private readonly SteamTexts _texts = new();
        private readonly Dictionary<uint, DateTime> _purchases = new();
        private readonly CPlayer_GetOwnedGames_Response _played = new();
        private readonly HttpClient _web;
        private int _textsSent;

        internal LimitedSteam()
        {
            Harness = new ManagerHarness(
                steamCatalog: true,
                manifestDownload: _ => Task.FromResult(OneChunkManifest()),
                requestOwnedGamesAsync: _ => Task.FromResult(PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(_played)));
            Harness.Session._steamId = new SteamID(76561198000000000UL);
            foreach (uint game in PlainGames)
            {
                Harness.Pics!.AddGame(game);
            }
            Harness.Pics!.AddGameWithDlc(GameWithDlc, Dlc);
            Harness.Pics.AddGameWithSharedDepot(GameWithBorrowedDepot, LendingTool, BorrowedDepot);
            Harness.Pics.AddGame(EarlyAccessGame, "prerelease");

            _web = new HttpClient(new CdnAuthorizationTests.CallbackHandler(SendTextAsync));
            SteamTexts.Connect(Harness.Catalog, requests => SendProductsAsync(requests, withoutTexts: false),
                requests => SendProductsAsync(requests, withoutTexts: true), _web);
            DaemonReliabilityTests.PrivateField(Harness.Catalog, "_requestAccessTokensAsync")
                .SetValue(Harness.Catalog, (Func<List<uint>, Task<SteamApps.PICSTokensCallback>>)SendTokensAsync);
            DaemonReliabilityTests.PrivateField(Harness.Session.LicenseManager, "_appPurchaseTimeLookup")
                .SetValue(Harness.Session.LicenseManager, _purchases);
        }

        internal ManagerHarness Harness { get; }
        internal int FullTexts { get; set; }
        // An app whose text comes in full when a normal request asks for it alone, also after the limit.
        internal uint? AnsweredAlone { get; init; }
        // An app whose text no request brings.
        internal uint? NeverSent { get; init; }
        // What the web host answers for an app's text; null breaks the connection.
        internal Func<uint, HttpStatusCode?> AddressAnswer { get; set; } = _ => HttpStatusCode.OK;
        // The web host sends this many texts and then waits for Release.
        internal int TextsBeforeHold { get; init; } = int.MaxValue;
        internal TaskCompletionSource Held { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal void Play(params uint[] games) =>
            _played.games.AddRange(games.Select(game => new CPlayer_GetOwnedGames_Response.Game { appid = (int)game, playtime_2weeks = 10 }));

        internal void Buy(int daysAgo, params uint[] games)
        {
            foreach (uint game in games)
            {
                _purchases[game] = DateTime.UtcNow.AddDays(-daysAgo);
            }
        }

        internal void GiveUp(uint game)
        {
            Harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(game);
            Harness.Session.LicenseManager._userLicenses.OwnedDepotIds.Remove(game + 1);
        }

        // Without the time it was made, so two lists of the same games are equal.
        internal async Task<CommandResponse> ListAsync()
        {
            CommandResponse list = await Harness.ListAsync();
            list.CompletedAt = default;
            return list;
        }

        private Task<SteamApps.PICSTokensCallback> SendTokensAsync(List<uint> appIds)
        {
            var message = new ClientMsgProtobuf<CMsgClientPICSAccessTokenResponse>(EMsg.ClientPICSAccessTokenResponse);
            message.Body.app_access_tokens.AddRange(appIds.Where(appId => appId == EarlyAccessGame)
                .Select(appId => new CMsgClientPICSAccessTokenResponse.AppToken { appid = appId, access_token = EarlyAccessToken }));
            message.Body.app_denied_tokens.AddRange(appIds.Where(appId => appId != EarlyAccessGame));
            return Task.FromResult(SteamTexts.Receive<SteamApps.PICSTokensCallback>(message));
        }

        private async Task<ProductAnswer> SendProductsAsync(List<SteamApps.PICSRequest> requests, bool withoutTexts)
        {
            ProductAnswer answer = await Harness.Pics!.ProductsAsync(requests);
            var message = new ClientMsgProtobuf<CMsgClientPICSProductInfoResponse>(EMsg.ClientPICSProductInfoResponse);
            message.Body.meta_data_only = withoutTexts;
            message.Body.http_host = withoutTexts ? WebHost : "";
            foreach (SteamApps.PICSRequest request in requests)
            {
                if (!answer.Results!.Single().Apps.TryGetValue(request.ID, out SteamApps.PICSProductInfoCallback.PICSProductInfo? app))
                {
                    message.Body.unknown_appids.Add(request.ID);
                    continue;
                }
                bool publicPartOnly = request.ID == EarlyAccessGame && request.AccessToken != EarlyAccessToken;
                (byte[] hash, byte[] text) = _texts.Add(request.ID, publicPartOnly ? PublicPart : app.KeyValues);
                bool full = !withoutTexts && request.ID != NeverSent && (FullTexts-- > 0 || (request.ID == AnsweredAlone && requests.Count == 1));
                message.Body.apps.Add(new CMsgClientPICSProductInfoResponse.AppInfo
                {
                    appid = request.ID,
                    change_number = BitConverter.ToUInt32(hash),
                    missing_token = publicPartOnly,
                    sha = hash,
                    size = (uint)text.Length,
                    buffer = full ? text : null
                });
            }
            typeof(ProductAnswer).GetProperty(nameof(ProductAnswer.Results))!
                .SetValue(answer, new ReadOnlyCollection<SteamApps.PICSProductInfoCallback>([SteamTexts.Receive<SteamApps.PICSProductInfoCallback>(message)]));
            return answer;
        }

        private async Task<HttpResponseMessage> SendTextAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _textsSent) > TextsBeforeHold)
            {
                Held.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
            }
            Uri address = request.RequestUri!;
            if (address.Host != WebHost || _texts.Find(address) is not byte[] text)
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
            HttpStatusCode status = AddressAnswer(uint.Parse(address.Segments[2].Trim('/'), CultureInfo.InvariantCulture))
                ?? throw new HttpRequestException("The connection was closed.");
            if (status != HttpStatusCode.OK)
            {
                return new HttpResponseMessage(status);
            }
            return new HttpResponseMessage(status) { Content = new ByteArrayContent(SteamTexts.Zip(text)) };
        }

        public void Dispose()
        {
            Release.TrySetResult();
            Harness.Dispose();
            _web.Dispose();
        }
    }
}
