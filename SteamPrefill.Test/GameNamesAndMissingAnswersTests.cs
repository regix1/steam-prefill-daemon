using LancachePrefill.Common;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class GameNamesAndMissingAnswersTests
{
    private const string BracketedName = "[REDACTED]";
    private const string Generation = "generation-one";
    private const uint GameId = 4600;
    private const uint OwnDepotId = GameId + 1;
    private const uint LinkedDepotId = GameId + 2;
    private const uint UnknownAppId = 4800;

    // The cases that fail inside print the name in a console line that reads square brackets as formatting.
    public enum NameReader
    {
        Library,
        EstimateSteamLeftUnanswered,
        CacheCheckMissingAManifest,
        CacheCheckSteamLeftUnanswered,
        CacheCheckThatFailed,
        PrefillBesideAnUnownedGame
    }

    public enum PlayTimeAnswer
    {
        Refused,
        Unanswered
    }

    public enum DepotLink
    {
        SharedApp,
        DlcApp
    }

    public enum CatalogReader
    {
        Library,
        Estimate,
        CacheCheck,
        Prefill
    }

    [Theory(Timeout = 60_000)]
    [InlineData(NameReader.Library)]
    [InlineData(NameReader.EstimateSteamLeftUnanswered)]
    [InlineData(NameReader.CacheCheckMissingAManifest)]
    [InlineData(NameReader.CacheCheckSteamLeftUnanswered)]
    [InlineData(NameReader.CacheCheckThatFailed)]
    [InlineData(NameReader.PrefillBesideAnUnownedGame)]
    public async Task GameNameWithSquareBrackets_IsAnsweredAsSteamWritesIt(NameReader reader)
    {
        // Saved manifests are found by app and depot id, so each case has its own game.
        uint appId = 4500 + (uint)reader * 10;
        uint depotId = appId + 1;
        uint unownedAppId = appId + 5;
        using ManagerHarness harness = CreateHarness(_ => reader switch
        {
            NameReader.EstimateSteamLeftUnanswered or NameReader.CacheCheckSteamLeftUnanswered =>
                Task.FromException<DepotManifest>(new SteamConnectionException(SteamFailure.GameDetailsUnavailable)),
            NameReader.CacheCheckMissingAManifest => Task.FromException<DepotManifest>(new IOException("no manifest")),
            NameReader.CacheCheckThatFailed => Task.FromException<DepotManifest>(new SteamConnectionException("unexpected answer")),
            _ => Task.FromResult(OneChunkManifest())
        });
        harness.Pics!.AddApp(appId, BuildGame(BracketedName, depotId));

        string? name;
        switch (reader)
        {
            case NameReader.Library:
                CommandResponse library = await InvokeAsync(harness.Commands, new CommandRequest { Id = "library", Type = "get-owned-games" });
                Assert.True(library.Success, library.Error);
                name = Assert.Single(Assert.IsType<List<OwnedGame>>(library.Data)).Name;
                break;
            case NameReader.EstimateSteamLeftUnanswered:
                name = Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { appId })).Name;
                break;
            case NameReader.PrefillBesideAnUnownedGame:
                harness.Pics.AddApp(unownedAppId, BuildGame(BracketedName, unownedAppId + 1));
                harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(unownedAppId);
                PrefillPage page = await PrefillAsync(harness, appId, unownedAppId);
                Assert.True(page.Operation.State == "completed", $"the run ended {page.Operation.State}, reason={page.Operation.Reason}");
                name = page.Items.Single(item => item.AppId == Text(appId)).Name;
                break;
            default:
                harness.Baselines.Commit(new[] { IncrementalBaselineStoreTests.CreateManifest(depotId, 1, ("chunk", 5)) }, Generation);
                CacheStatusResult check = await harness.Manager.CheckCacheStatusAsync(
                    new List<CachedDepotInput> { new() { AppId = appId, DepotId = depotId, ManifestId = 1 } },
                    appIds: new List<uint> { appId },
                    scope: new List<CacheAppScope> { new() { AppId = appId, Authority = CacheAuthority.Snapshot } },
                    version: 2,
                    cacheGeneration: Generation);
                name = Assert.Single(check.Apps).Name;
                break;
        }

        Assert.True(name == BracketedName, $"{reader}: Steam names the game \"{BracketedName}\" and the daemon answered \"{name}\"");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(PlayTimeAnswer.Refused)]
    [InlineData(PlayTimeAnswer.Unanswered)]
    public async Task LibraryWithoutAPlayTimeAnswer_StillListsTheGames(PlayTimeAnswer answer)
    {
        using ManagerHarness harness = CreateHarness(
            _ => Task.FromResult(OneChunkManifest()),
            _ => answer == PlayTimeAnswer.Refused
                ? Task.FromResult(PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(new CPlayer_GetOwnedGames_Response(), EResult.Fail))
                : Task.FromException<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>(new TimeoutException()));
        harness.Pics!.AddGame(GameId);

        CommandResponse library = await InvokeAsync(harness.Commands, new CommandRequest { Id = "library", Type = "get-owned-games" });

        Assert.True(library.Success,
            $"the library did not load after Steam answered its app details, because the play-time request was {answer}: "
            + $"code={library.ErrorCode}, text={library.Error}");
        Assert.Equal(GameId, Assert.Single(Assert.IsType<List<OwnedGame>>(library.Data)).AppId);
    }

    [Theory(Timeout = 60_000)]
    [InlineData(DepotLink.SharedApp)]
    [InlineData(DepotLink.DlcApp)]
    public async Task DepotLinkedToAnAppSteamDoesNotKnow_CostsOnlyThatDepot(DepotLink link)
    {
        using ManagerHarness harness = CreateHarness(_ => Task.FromResult(OneChunkManifest()));
        var linkedDepot = new KeyValue(Text(LinkedDepotId)) { Children = { new KeyValue("depotfromapp", Text(UnknownAppId)) } };
        if (link == DepotLink.DlcApp)
        {
            linkedDepot.Children.Add(new KeyValue("dlcappid", Text(UnknownAppId)));
        }
        uint appId = GameId + 10 + (uint)link * 10;
        KeyValue game = BuildGame("Game", appId + 1);
        game["depots"].Children.Add(linkedDepot);
        harness.Pics!.AddApp(appId, game);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.Add(UnknownAppId);

        PrefillPage page = await PrefillAsync(harness, appId);

        // A game with an unresolved DLC depot still counts as incomplete, so only the download of its own depot is asserted.
        Assert.True(harness.Chunks.Requests == 1,
            $"{link}: the game's own depot was not prefilled because its other depot links to app {UnknownAppId}, which Steam does not know: "
            + $"state={page.Operation.State}, completed={page.Operation.CompletedApps}, failed={page.Operation.FailedApps}, "
            + $"chunkRequests={harness.Chunks.Requests}");
    }

    [Fact(Timeout = 60_000)]
    public async Task SteamGoneSilentAfterTheLastGame_LeavesTheRunCompleted()
    {
        ManagerHarness? current = null;
        using ManagerHarness harness = CreateHarness(_ =>
        {
            // Every app-details answer from here on is cut off, so a request sent after the game's download fails.
            current!.Pics!.Complete = false;
            return Task.FromResult(OneChunkManifest());
        });
        current = harness;
        harness.Pics!.AddGame(GameId);

        // The second app is neither owned nor known to Steam.
        PrefillPage page = await PrefillAsync(harness, GameId, UnknownAppId);

        Assert.Equal(1, page.Operation.CompletedApps);
        Assert.True(page.Operation.State == "completed",
            $"every game of the run was done and the run still ended {page.Operation.State}, reason={page.Operation.Reason}");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(CatalogReader.Library, false)]
    [InlineData(CatalogReader.Library, true)]
    [InlineData(CatalogReader.Estimate, false)]
    [InlineData(CatalogReader.Estimate, true)]
    [InlineData(CatalogReader.CacheCheck, false)]
    [InlineData(CatalogReader.CacheCheck, true)]
    [InlineData(CatalogReader.Prefill, false)]
    [InlineData(CatalogReader.Prefill, true)]
    public async Task OwnedAppsSteamLeavesOut_AreNotAskedForAgainOneByOne(CatalogReader reader, bool leftOutAreDlc)
    {
        // Twenty left-out apps, so the shared requests ask for several apps each and a request for one app stands out.
        uint[] leftOut = Enumerable.Range(0, 20).Select(index => UnknownAppId + (uint)index).ToArray();
        using ManagerHarness harness = CreateHarness(_ => Task.FromResult(OneChunkManifest()));
        uint appId = GameId + 100 + (uint)reader * 10 + (leftOutAreDlc ? 5u : 0u);
        KeyValue game = BuildGame("Game", appId + 1);
        if (leftOutAreDlc)
        {
            game["common"].Children.Add(new KeyValue("listofdlc", string.Join(",", leftOut)));
        }
        harness.Pics!.AddApp(appId, game);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.UnionWith(leftOut);
        uint[] requested = leftOutAreDlc ? new[] { appId } : leftOut.Append(appId).ToArray();

        switch (reader)
        {
            case CatalogReader.Library:
                Assert.Contains(await harness.Manager.GetAllAvailableAppsAsync(), app => app.AppId == appId);
                break;
            case CatalogReader.Estimate:
                List<AppStatus> sizes = await harness.Manager.GetSelectedAppsStatusAsync(requested.ToList());
                Assert.Equal(requested.Order(), sizes.Select(app => app.AppId).Order());
                Assert.All(sizes, app => Assert.Equal(app.AppId == appId && !leftOutAreDlc ? null : "size-failed", app.UnavailableReasonCode));
                break;
            case CatalogReader.CacheCheck:
                CacheStatusResult check = await harness.Manager.CheckCacheStatusAsync(
                    new List<CachedDepotInput>(),
                    appIds: requested.ToList(),
                    scope: requested.Select(id => new CacheAppScope { AppId = id, Authority = CacheAuthority.Empty }).ToList(),
                    version: 2);
                Assert.Equal(leftOutAreDlc ? CacheOutcome.Unknown : CacheOutcome.Outdated, check.Apps.Single(app => app.AppId == appId).Outcome);
                break;
            default:
                PrefillPage page = await PrefillAsync(harness, requested);
                Assert.Equal(leftOutAreDlc ? 0 : 1, page.Operation.CompletedApps);
                Assert.Equal(leftOutAreDlc ? 1 : leftOut.Length, page.Operation.FailedApps);
                break;
        }

        List<List<uint>> requests = harness.Pics.TokenRequests.ToList();
        Assert.All(leftOut, id => Assert.Contains(requests, request => request.Contains(id)));
        int alone = requests.Count(request => request.Count == 1 && leftOut.Contains(request[0]));
        Assert.True(alone == 0,
            $"{reader}: Steam left {leftOut.Length} owned {(leftOutAreDlc ? "DLC" : "apps")} out of its answer, and the daemon sent "
            + $"{alone} more requests for them, one app each");
    }

    private static ManagerHarness CreateHarness(
        Func<DepotInfo, Task<DepotManifest>> manifestDownload,
        Func<CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>>? requestOwnedGamesAsync = null)
    {
        var harness = new ManagerHarness(
            steamCatalog: true,
            manifestDownload: manifestDownload,
            requestOwnedGamesAsync: requestOwnedGamesAsync
                ?? (_ => Task.FromResult(PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(new CPlayer_GetOwnedGames_Response()))));
        harness.Session._steamId = new SteamID(76561198000000000UL);
        return harness;
    }

    private static KeyValue BuildGame(string name, uint depotId) =>
        UnknownAppValuesTests.BuildGameKeyValues(name, depotId, osList: "windows", language: "english");

    private static string Text(uint id) => id.ToString(System.Globalization.CultureInfo.InvariantCulture);

    internal static async Task<PrefillPage> PrefillAsync(ManagerHarness harness, params uint[] appIds)
    {
        StatusData status = await harness.StatusAsync();
        CommandRequest request = harness.PrefillRequest(status, appIds[0]);
        request.Parameters!["appIds"] = "[" + string.Join(",", appIds) + "]";
        request.Parameters["os"] = "windows";

        CommandResponse accepted = await InvokeAsync(harness.Commands, request);
        Assert.True(accepted.Success, accepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        return Assert.IsType<PrefillPage>((await InvokeAsync(harness.Commands, new CommandRequest
        {
            Type = "get-operation",
            Parameters = new Dictionary<string, string>
            {
                ["operationId"] = request.Id,
                ["daemonInstanceId"] = status.DaemonInstanceId!
            }
        })).Data);
    }
}
