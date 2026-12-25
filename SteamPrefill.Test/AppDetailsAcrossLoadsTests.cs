using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using ProductAnswer = SteamKit2.AsyncJobMultiple<SteamKit2.SteamApps.PICSProductInfoCallback>.ResultSet;

namespace SteamPrefill.Test;

// Steam can leave an app's details out of one answer and send them in the next one, so two loads that run side by side
// can know different things about the same game.  A run has to report each game by the details it holds itself.
[Collection("SteamAccountFile")]
public sealed class AppDetailsAcrossLoadsTests
{
    private const uint GameBefore = 100_010;
    private const uint Game = 100_020;
    private const uint GameAfter = 100_030;
    private const uint GameWithDlc = 200_000;
    private const uint Dlc = 200_010;
    private const uint GameWithBorrowedDepot = 300_000;
    private const uint LendingTool = 300_010;
    private const uint BorrowedDepot = 300_011;

    [Theory(Timeout = 60_000)]
    [InlineData("picker", GameBefore)]
    [InlineData("picker", GameAfter)]
    [InlineData("cache check", GameBefore)]
    [InlineData("cache check", GameAfter)]
    public async Task GameTheRunCouldNotRead_IsNamedAsFailedAlsoWhenAnotherLoadReadsItMeanwhile(string reader, uint downloading)
    {
        using var steam = new SteamWithGaps { Hidden = Game };

        PrefillPage run = await steam.RunWhileDownloadingAsync(downloading, () => steam.ReadAgainAsync(reader, Game), GameBefore, Game, GameAfter);

        AssertCurrentOrFailed(run, Game, await steam.CurrentDepotsAsync(Game),
            $"The run could not read game {Game}, and the {reader} read it while the run downloaded game {downloading}");
    }

    [Theory(Timeout = 60_000)]
    [InlineData("picker", GameBefore)]
    [InlineData("picker", GameAfter)]
    [InlineData("cache check", GameBefore)]
    [InlineData("cache check", GameAfter)]
    public async Task UpdateTheRunCouldNotRead_IsNotReportedAsCompletedWithTheOldVersion(string reader, uint downloading)
    {
        using var steam = new SteamWithGaps();
        await steam.ListAsync();
        steam.Update(Game);
        steam.Hidden = Game;

        PrefillPage run = await steam.RunWhileDownloadingAsync(downloading, () => steam.ReadAgainAsync(reader, Game), GameBefore, Game, GameAfter);

        AssertCurrentOrFailed(run, Game, await steam.CurrentDepotsAsync(Game),
            $"The run could not read the update of game {Game}, and the {reader} read it while the run downloaded game {downloading}");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(false, GameBefore)]
    [InlineData(false, GameAfter)]
    [InlineData(true, GameBefore)]
    [InlineData(true, GameAfter)]
    public async Task DlcTheRunCouldNotRead_IsNotLeftOutOfACompletedGame(bool olderVersionRead, uint downloading)
    {
        using var steam = new SteamWithGaps();
        if (olderVersionRead)
        {
            await steam.ListAsync();
            steam.Update(GameWithDlc);
        }
        steam.Hidden = Dlc;

        PrefillPage run = await steam.RunWhileDownloadingAsync(downloading, () => steam.ReadAgainAsync("cache check", GameWithDlc), GameBefore, GameWithDlc, GameAfter);

        AssertCurrentOrFailed(run, GameWithDlc, await steam.CurrentDepotsAsync(GameWithDlc),
            $"The run could not read DLC {Dlc} of game {GameWithDlc}, and a cache check read it while the run downloaded game {downloading}");
    }

    // The later check meets an update that Steam does not send, or the version the run has read.
    [Theory(Timeout = 60_000)]
    [InlineData(Game, Game, true, GameBefore)]
    [InlineData(Game, Game, true, GameAfter)]
    [InlineData(Game, Game, false, GameBefore)]
    [InlineData(GameWithDlc, Dlc, true, GameBefore)]
    [InlineData(GameWithDlc, Dlc, true, GameAfter)]
    [InlineData(GameWithDlc, Dlc, false, GameBefore)]
    public async Task GameTheRunHasRead_IsCompletedAlsoWhenALaterCacheCheckCannotReadIt(uint game, uint hiddenLater, bool updated, uint downloading)
    {
        using var steam = new SteamWithGaps();
        string depotsTheRunRead = await steam.CurrentDepotsAsync(game);

        PrefillPage run = await steam.RunWhileDownloadingAsync(downloading, async () =>
        {
            if (updated)
            {
                steam.Update(game);
            }
            steam.Hidden = hiddenLater;
            // Whether the check answers or fails is its own matter; the run already has the details.
            await Record.ExceptionAsync(() => steam.CheckAsync(game));
        }, GameBefore, game, GameAfter);

        AssertCompleted(run, game, depotsTheRunRead,
            $"The run had the details of game {game}, and a cache check could not read app {hiddenLater} while the run downloaded game {downloading}");
    }

    // The check fails after the run has read its games and before it lists them.
    [Theory(Timeout = 60_000)]
    [InlineData(Game, Game)]
    [InlineData(GameWithDlc, Dlc)]
    public async Task GameTheRunHasRead_IsCompletedAlsoWhenACacheCheckFailsBeforeTheRunListsIt(uint game, uint hiddenLater)
    {
        using var steam = new SteamWithGaps();
        string depotsTheRunRead = await steam.CurrentDepotsAsync(game);
        CacheStatusResult? check = null;

        PrefillPage run = await steam.RunWhileListingAsync(game, async () =>
        {
            steam.Update(game);
            steam.Hidden = hiddenLater;
            check = await steam.CheckAsync(game);
            steam.Hidden = null;
        });

        Assert.Equal(CacheReason.InspectionFailed, Assert.Single(check!.Apps).Reason);
        AssertCompleted(run, game, depotsTheRunRead,
            $"The run had the details of game {game}, and a cache check could not read app {hiddenLater} before the run listed its games");
    }

    [Fact(Timeout = 60_000)]
    public async Task GameTheRunCouldNotRead_IsNamedAsFailedAlsoWhenACacheCheckReadsItBeforeTheRunListsIt()
    {
        using var steam = new SteamWithGaps { Hidden = Game };

        PrefillPage run = await steam.RunWhileListingAsync(Game, () => steam.ReadAgainAsync("cache check", Game));

        Assert.True(ItemOf(run, Game) is { Result: "failed", Reason: "game-details-unavailable" },
            $"The run could not read game {Game}, and a cache check read it before the run listed its games. {Describe(run, Game)}.");
    }

    // The account seems not to own the picked game, and only a missing package can explain that.  A DLC has its own type.
    [Theory(Timeout = 60_000)]
    [InlineData(true, "failed", "game-details-unavailable", "size-failed", CacheReason.InspectionFailed)]
    [InlineData(false, "skipped", "notAttempted", null, CacheReason.MissingApp)]
    public async Task PickedGameTheAccountSeemsNotToOwn_CountsAsNotReadOnlyWhileAPackageIsMissing(
        bool packageLeftOut, string result, string reason, string? sizeReason, CacheReason checkReason)
    {
        using var steam = new SteamWithGaps();
        await steam.LoadLicensesAsync(packageLeftOut);
        uint[] picked = [GameBefore, Game, Dlc];

        PrefillPage run = await steam.RunAsync(("appIds", Json(picked)));
        List<AppStatus> sizes = await steam.Harness.Manager.GetSelectedAppsStatusAsync(picked.ToList());
        CacheStatusResult check = await steam.Harness.Manager.CheckCacheStatusAsync([], appIds: picked.ToList(),
            scope: picked.Select(game => new CacheAppScope { AppId = game, Authority = CacheAuthority.Empty }).ToList(), version: 2);

        Assert.Equal((result, reason), (ItemOf(run, Game).Result, ItemOf(run, Game).Reason));
        Assert.Equal("completed", ItemOf(run, GameBefore).Result);
        Assert.Equal("notAttempted", ItemOf(run, Dlc).Reason);
        Assert.Equal(picked.Take(packageLeftOut ? 2 : 1), sizes.Select(size => size.AppId).Order());
        Assert.Equal(sizeReason, sizes.SingleOrDefault(size => size.AppId == Game)?.UnavailableReasonCode);
        Assert.Equal((checkReason, CacheReason.MissingApp),
            (check.Apps.Single(app => app.AppId == Game).Reason, check.Apps.Single(app => app.AppId == Dlc).Reason));
    }

    // Most popular games belong to others, so one of them is no sign of a missing package.
    [Fact(Timeout = 60_000)]
    public async Task PopularGameTheAccountDoesNotOwn_IsLeftOutAlsoWhileAPackageIsMissing()
    {
        using var steam = new SteamWithGaps();
        await steam.LoadLicensesAsync(packageLeftOut: true);
        using var popular = new PopularGamesAddress("200 OK",
            $"{{\"response\":{{\"ranks\":[{{\"rank\":1,\"appid\":{Game}}},{{\"rank\":2,\"appid\":{GameBefore}}}]}}}}");

        PrefillPage run = await steam.RunAsync(("top", "50"));

        Assert.True(popular.Asked, "The run did not ask for the popular games.");
        Assert.Equal("completed", run.Operation.State);
        Assert.DoesNotContain(run.Items, item => item.Result == "failed");
    }

    // The depot names the lending app and has a manifest of its own, so nothing has to be read from that app.
    [Theory(Timeout = 60_000)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task GameWithItsOwnManifest_IsDownloadedAfterARunThatCouldNotReadTheLendingApp(bool olderVersionRead, bool readableAgain)
    {
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues($"App {Game}", Game + 1, osList: "windows", language: "english");
        details["depots"][$"{Game + 1}"].Children.Add(new KeyValue("depotfromapp", $"{LendingTool}"));
        using var steam = new SteamWithGaps();
        steam.Harness.Pics!.AddApp(Game, details);
        if (olderVersionRead)
        {
            await steam.ListAsync();
            steam.Update(LendingTool);
        }
        steam.Hidden = LendingTool;
        await steam.RunAsync(("appIds", Json(GameWithBorrowedDepot)));
        if (readableAgain)
        {
            steam.Hidden = null;
        }

        PrefillPage run = await steam.RunAsync(("appIds", Json(Game)), ("os", "windows"));

        AssertCompleted(run, Game, await steam.CurrentDepotsAsync(Game),
            $"An earlier run could not read app {LendingTool}, which game {Game} only names beside its own manifest");
    }

    // A client that reads "notAttempted" tells the person that the run stopped before it came to that app.
    [Fact(Timeout = 60_000)]
    public async Task PrefillAll_NamesTheUnreadGameAsFailedAndNoOtherAppAsNotAttempted()
    {
        using var steam = new SteamWithGaps { Hidden = Game };

        PrefillPage run = await steam.RunAsync(("all", "true"));

        string[] notAttempted = run.Items.Where(item => item.Reason == "notAttempted").Select(item => item.AppId).ToArray();
        Assert.True(run.Operation.State == "failed" && ItemOf(run, Game).Result == "failed" && notAttempted.Length == 0,
            $"Steam never sent the details of owned game {Game}. {Describe(run, Game)}, and {notAttempted.Length} of its {run.Items.Count} apps count as not attempted [{string.Join(", ", notAttempted)}].");
    }

    [Theory(Timeout = 60_000)]
    [InlineData("macos")]
    [InlineData("linux")]
    public async Task GameWithoutAWindowsVersion_IsListedAndDownloadedForItsOwnSystemOnly(string system)
    {
        const uint game = 400_000;
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues($"App {game}", game + 1, osList: system, language: "english");
        details["common"].Children.Add(new KeyValue("oslist", system));
        using var steam = new SteamWithGaps();
        steam.Harness.Pics!.AddApp(game, details);

        CommandResponse list = await steam.ListAsync();
        PrefillPage ownSystem = await steam.RunAsync(("appIds", Json(game)), ("os", system));
        PrefillPage windowsOnly = await steam.RunAsync(("appIds", Json(game)), ("os", "windows"));

        Assert.True(list.Success, list.Error);
        bool listed = Assert.IsType<List<OwnedGame>>(list.Data).Any(owned => owned.AppId == game);
        Assert.True(listed && IsCompleted(ownSystem, game, await steam.CurrentDepotsAsync(game))
                && windowsOnly.Operation.State == "completed" && ItemOf(windowsOnly, game).Result == "skipped",
            $"Game {game} exists only for {system}. The picker {(listed ? "lists it" : "leaves it out")}. With {system} selected: {Describe(ownSystem, game)}. With Windows only: {Describe(windowsOnly, game)}.");
    }

    [Theory(Timeout = 60_000)]
    [InlineData("refuses the connection", null, null)]
    [InlineData("never answers", null, null)]
    [InlineData("answers with an error", "503 Service Unavailable", "")]
    [InlineData("answers with a web page", "200 OK", "<html><body>Sorry!</body></html>")]
    [InlineData("answers without a list", "200 OK", "{\"response\":{}}")]
    [InlineData("answers with an empty object", "200 OK", "{}")]
    public async Task TopGames_FailWhenTheListCannotBeRead(string address, string? status, string? body)
    {
        using var steam = new SteamWithGaps();
        using var popular = new PopularGamesAddress(status, body);
        if (address == "refuses the connection")
        {
            popular.Refuse();
        }

        PrefillPage run = await steam.RunAsync(("top", "50"));

        Assert.True(popular.Asked, "The run did not ask for the popular games.");
        Assert.True(run.Operation.State == "failed",
            $"The address of the popular games {address}, but the run ended as {run.Operation.State} with {run.Operation.TotalApps} games.");
    }

    [Fact(Timeout = 60_000)]
    public async Task TopGames_EndWellWithAListOfFewerThanFiftyGames()
    {
        const uint gameOfOthers = 500_000;
        using var steam = new SteamWithGaps();
        using var popular = new PopularGamesAddress("200 OK",
            $"{{\"response\":{{\"ranks\":[{{\"rank\":1,\"appid\":{gameOfOthers}}},{{\"rank\":2,\"appid\":{Game}}}]}}}}");

        PrefillPage run = await steam.RunAsync(("top", "50"));

        Assert.True(popular.Asked, "The run did not ask for the popular games.");
        AssertCompleted(run, Game, await steam.CurrentDepotsAsync(Game), $"The list of popular games names 2 games, and the account owns game {Game}");
    }

    private static string Json(params uint[] appIds) => JsonSerializer.Serialize(appIds);

    private static PrefillItem ItemOf(PrefillPage run, uint game) => run.Items.Single(item => item.AppId == $"{game}");

    private static string DepotsOf(PrefillItem item) =>
        string.Join(", ", (item.Depots ?? []).OrderBy(depot => depot.DepotId).Select(depot => $"{depot.DepotId}: {depot.ManifestId}"));

    private static string Describe(PrefillPage run, uint game)
    {
        PrefillItem item = ItemOf(run, game);
        return $"The run ended as {run.Operation.State} and shows game {game} as {item.Result} ({item.Reason}) with depots [{DepotsOf(item)}]";
    }

    private static bool IsCompleted(PrefillPage run, uint game, string depots) =>
        run.Operation.State == "completed" && ItemOf(run, game) is { Result: "completed" } item && DepotsOf(item) == depots;

    private static void AssertCompleted(PrefillPage run, uint game, string depots, string situation) =>
        Assert.True(IsCompleted(run, game, depots), $"{situation}. {Describe(run, game)}; the game has [{depots}].");

    // Both ends are honest: the game with all its current files, or a run that says the game failed.
    private static void AssertCurrentOrFailed(PrefillPage run, uint game, string depots, string situation) =>
        Assert.True(IsCompleted(run, game, depots) || (run.Operation.State == "failed" && ItemOf(run, game).Result == "failed"),
            $"{situation}. {Describe(run, game)}; the game has [{depots}].");

    // One account's library on a Steam that does not send the text of the app in Hidden: a normal request gets an empty
    // text with its size and hash, and the web address has no such file.  Every other text comes both ways.
    private sealed class SteamWithGaps : IDisposable
    {
        private const string WebHost = "clientconfig.akamai.steamstatic.com";
        private readonly ConcurrentDictionary<string, byte[]> _texts = new();
        private readonly HttpClient _web;
        private readonly TaskCompletionSource _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private uint? _heldDepot;
        private uint? _heldText;

        internal SteamWithGaps()
        {
            Harness = new ManagerHarness(steamCatalog: true, manifestDownload: SendManifestAsync);
            Harness.Pics!.AddGame(GameBefore);
            Harness.Pics.AddGame(Game);
            Harness.Pics.AddGame(GameAfter);
            Harness.Pics.AddGameWithDlc(GameWithDlc, Dlc);
            Harness.Pics.AddGameWithSharedDepot(GameWithBorrowedDepot, LendingTool, BorrowedDepot);

            _web = new HttpClient(new CdnAuthorizationTests.CallbackHandler(async request =>
            {
                await HoldAsync(request.RequestUri!);
                return SendText(request);
            }));
            Replace("_requestProductsAsync", (List<SteamApps.PICSRequest> requests) => SendProductsAsync(requests, withoutTexts: false));
            Replace("_requestHashesAsync", (List<SteamApps.PICSRequest> requests) => SendProductsAsync(requests, withoutTexts: true));
            Replace("_detailsClient", _web);
        }

        internal ManagerHarness Harness { get; }
        internal uint? Hidden { get; set; }

        internal Task<CommandResponse> ListAsync() => InvokeAsync(Harness.Commands, new CommandRequest { Type = "get-owned-games" });

        internal Task<CacheStatusResult> CheckAsync(uint game) => Harness.Manager.CheckCacheStatusAsync(
            [new CachedDepotInput { AppId = game, DepotId = game + 1, ManifestId = 1 }],
            appIds: [game],
            scope: [new CacheAppScope { AppId = game, Authority = CacheAuthority.Snapshot }],
            version: 2);

        internal async Task ReadAgainAsync(string reader, uint game)
        {
            Hidden = null;
            await (reader == "picker" ? ListAsync() : (Task)CheckAsync(game));
        }

        // Gives the app new manifests, and with them a new text and hash.
        internal void Update(uint app)
        {
            switch (app)
            {
                case GameWithDlc:
                    Harness.Pics!.AddGameWithDlc(GameWithDlc, Dlc);
                    break;
                case LendingTool:
                    Harness.Pics!.AddGameWithSharedDepot(GameWithBorrowedDepot, LendingTool, BorrowedDepot);
                    break;
                default:
                    Harness.Pics!.AddGame(app);
                    break;
            }
        }

        // The depots of a game and its DLC with the manifests Steam names now.
        internal async Task<string> CurrentDepotsAsync(uint game)
        {
            uint[] owners = game == GameWithDlc ? [game, Dlc] : [game];
            ProductAnswer answer = await Harness.Pics!.ProductsAsync(owners.Select(owner => new SteamApps.PICSRequest(owner)).ToList());
            return string.Join(", ", owners.Select(owner =>
                $"{owner + 1}: {answer.Results!.Single().Apps[owner].KeyValues["depots"][$"{owner + 1}"]["manifests"]["public"]["gid"].AsUnsignedLong()}"));
        }

        internal async Task<PrefillPage> RunAsync(params (string Key, string Value)[] options) => await EndAsync(await StartAsync(options));

        // Holds the run at the manifest download of one of its games until the other work is done.
        internal Task<PrefillPage> RunWhileDownloadingAsync(uint heldGame, Func<Task> otherWork, params uint[] games)
        {
            _heldDepot = heldGame + 1;
            return RunWhileHeldAsync(otherWork, games);
        }

        // Holds the run between the refresh of its games and its list of them until the other work is done.  The load in
        // between is the first to ask for an app that a depot with its own manifest names.
        internal Task<PrefillPage> RunWhileListingAsync(uint game, Func<Task> otherWork)
        {
            KeyValue details = UnknownAppValuesTests.BuildGameKeyValues($"App {GameAfter}", GameAfter + 1, osList: "windows", language: "english");
            details["depots"][$"{GameAfter + 1}"].Children.Add(new KeyValue("depotfromapp", $"{LendingTool}"));
            Harness.Pics!.AddApp(GameAfter, details);
            _heldText = LendingTool;
            return RunWhileHeldAsync(otherWork, game, GameAfter);
        }

        // The account owns one game by a package Steam describes.  Steam leaves the other package out, or it holds a
        // game nobody asks for.
        internal async Task LoadLicensesAsync(bool packageLeftOut)
        {
            LicenseManager licenses = Harness.Session.LicenseManager;
            DaemonReliabilityTests.PrivateField(licenses, "_requestProductsAsync").SetValue(licenses,
                (List<SteamApps.PICSRequest> requests) => Harness.Pics!.ProductsAsync(requests));
            uint[] packages = LicenseManagerTests.ThreePackages[..2];
            Harness.Pics!.AddPackage(packages[0], LicenseManagerTests.CreatePackageKeyValues(packages[0], GameBefore, GameBefore + 1, false, null));
            if (!packageLeftOut)
            {
                Harness.Pics.AddPackage(packages[1], LicenseManagerTests.CreatePackageKeyValues(packages[1], GameAfter, GameAfter + 1, false, null));
            }
            LicenseManagerTests.InvokeLicenseListCallback(Harness.Session,
                packages.Select(package => LicenseManagerTests.CreateLicense(package, DateTime.UtcNow, 0)).ToArray());
            await Harness.Session.WaitForLicenseCallback(TimeSpan.FromSeconds(5));
        }

        private async Task<PrefillPage> RunWhileHeldAsync(Func<Task> otherWork, params uint[] games)
        {
            CommandRequest run = await StartAsync(("appIds", Json(games)));
            await Task.WhenAny(_held.Task, Harness.Owner.WaitAsync());
            await otherWork();
            _release.TrySetResult();
            return await EndAsync(run);
        }

        private async Task<CommandRequest> StartAsync(params (string Key, string Value)[] options)
        {
            CommandRequest run = Harness.PrefillRequest(await Harness.StatusAsync(), 0);
            run.Parameters!.Remove("appIds");
            foreach ((string key, string value) in options)
            {
                run.Parameters[key] = value;
            }
            CommandResponse accepted = await InvokeAsync(Harness.Commands, run);
            Assert.True(accepted.Success, accepted.Error);
            return run;
        }

        private async Task<PrefillPage> EndAsync(CommandRequest run)
        {
            await Harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(50));
            CommandResponse page = await InvokeAsync(Harness.Commands, new CommandRequest
            {
                Type = "get-operation",
                Parameters = new() { ["operationId"] = run.Id, ["daemonInstanceId"] = run.Parameters!["daemonInstanceId"] }
            });
            return Assert.IsType<PrefillPage>(page.Data);
        }

        private async Task<DepotManifest> SendManifestAsync(DepotInfo depot)
        {
            if (depot.DepotId == _heldDepot)
            {
                _held.TrySetResult();
                await _release.Task;
            }
            return OneChunkManifest();
        }

        // A daemon that never asks for hashes or web texts has no field for them.
        private void Replace(string field, object value) =>
            DaemonReliabilityTests.PrivateField(Harness.Catalog, field)?.SetValue(Harness.Catalog, value);

        private async Task<ProductAnswer> SendProductsAsync(List<SteamApps.PICSRequest> requests, bool withoutTexts)
        {
            ProductAnswer answer = await Harness.Pics!.ProductsAsync(requests);
            Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> known = answer.Results!.Single().Apps;
            var message = new ClientMsgProtobuf<CMsgClientPICSProductInfoResponse>(EMsg.ClientPICSProductInfoResponse);
            message.Body.meta_data_only = withoutTexts;
            message.Body.http_host = withoutTexts ? WebHost : "";
            message.Body.unknown_appids.AddRange(requests.Select(request => request.ID).Except(known.Keys));
            foreach ((uint appId, SteamApps.PICSProductInfoCallback.PICSProductInfo app) in known)
            {
                using var text = new MemoryStream();
                app.KeyValues.SaveToStream(text, asBinary: false);
                byte[] hash = SHA1.HashData(text.ToArray());
                // The hash leaves out the zero byte that ends each text.
                text.WriteByte(0);
                _texts[$"/appinfo/{appId}/sha/{Convert.ToHexString(hash).ToLowerInvariant()}.txt.gz"] = text.ToArray();
                message.Body.apps.Add(new CMsgClientPICSProductInfoResponse.AppInfo
                {
                    appid = appId,
                    change_number = BitConverter.ToUInt32(hash),
                    sha = hash,
                    size = (uint)text.Length,
                    buffer = withoutTexts || appId == Hidden ? null : text.ToArray()
                });
            }
            // SteamKit2 reads the message the way it reads one that came from Steam.
            var callback = (SteamApps.PICSProductInfoCallback)Activator.CreateInstance(typeof(SteamApps.PICSProductInfoCallback),
                BindingFlags.Instance | BindingFlags.NonPublic, null, [new PacketClientMsgProtobuf(message.MsgType, message.Serialize())], null)!;
            typeof(ProductAnswer).GetProperty(nameof(ProductAnswer.Results))!
                .SetValue(answer, new ReadOnlyCollection<SteamApps.PICSProductInfoCallback>([callback]));
            return answer;
        }

        private async Task HoldAsync(Uri address)
        {
            if (address.Segments[2] == $"{_heldText}/")
            {
                // Only the run waits, so another load can read the same app meanwhile.
                _heldText = null;
                _held.TrySetResult();
                await _release.Task;
            }
        }

        private HttpResponseMessage SendText(HttpRequestMessage request)
        {
            Uri address = request.RequestUri!;
            if (address.Host != WebHost || !_texts.TryGetValue(address.AbsolutePath, out byte[]? text) || address.Segments[2] == $"{Hidden}/")
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
            using var zipped = new MemoryStream();
            using (var gzip = new GZipStream(zipped, CompressionMode.Compress, leaveOpen: true))
            {
                gzip.Write(text);
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipped.ToArray()) };
        }

        public void Dispose()
        {
            _release.TrySetResult();
            Harness.Dispose();
            _web.Dispose();
        }
    }

    // The daemon asks for the popular games with a client of its own.  .NET announces each request before it connects,
    // and this sends the one for that list to a listener on this machine, which stays silent when it has no status.
    private sealed class PopularGamesAddress : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>, IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly ConcurrentBag<IDisposable> _subscriptions = new();
        private readonly EndPoint _address;

        internal PopularGamesAddress(string? status, string? body)
        {
            _listener.Start();
            _address = _listener.LocalEndpoint;
            if (status != null)
            {
                _ = AnswerAsync($"HTTP/1.1 {status}\r\nContent-Length: {body!.Length}\r\nConnection: close\r\n\r\n{body}");
            }
            _subscriptions.Add(DiagnosticListener.AllListeners.Subscribe(this));
        }

        internal bool Asked { get; private set; }

        internal void Refuse() => _listener.Stop();

        private async Task AnswerAsync(string answer)
        {
            while (true)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                NetworkStream stream = client.GetStream();
                _ = await stream.ReadAsync(new byte[4096]);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(answer));
            }
        }

        public void OnNext(DiagnosticListener source)
        {
            if (source.Name == "HttpHandlerDiagnosticListener")
            {
                _subscriptions.Add(source.Subscribe(this));
            }
        }

        public void OnNext(KeyValuePair<string, object?> message)
        {
            if (message.Key == "System.Net.Http.HttpRequestOut.Start"
                && message.Value!.GetType().GetProperty("Request")!.GetValue(message.Value) is HttpRequestMessage { RequestUri.AbsolutePath: "/ISteamChartsService/GetMostPlayedGames/v1/" } request)
            {
                Asked = true;
                request.RequestUri = new Uri($"http://{_address}/");
            }
        }

        public void OnCompleted()
        {
        }

        public void OnError(Exception error)
        {
        }

        public void Dispose()
        {
            foreach (IDisposable subscription in _subscriptions)
            {
                subscription.Dispose();
            }
            _listener.Stop();
        }
    }
}
