using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using LancachePrefill.Common;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class PrefillCatalogAndMissingAppTests
{
    private const uint PrimaryAppId = 4300;
    private const uint PrimaryDepotId = PrimaryAppId + 1;
    private const uint SecondaryAppId = 4310;
    private const uint SecondaryDepotId = SecondaryAppId + 1;

    public enum CatalogRefreshCase
    {
        UpdatedBaseGame,
        UpdatedDlc,
        NewRecentlyPlayedGame
    }

    public enum MissingAppCase
    {
        PrefillSelectedGame,
        PrefillOwnedDlc,
        EstimateSelectedGame,
        CacheCheckSelectedGame,
        LibraryOwnedGame,
        PrefillUnownedGame
    }

    [Theory(Timeout = 60_000)]
    [InlineData(CatalogRefreshCase.UpdatedBaseGame)]
    [InlineData(CatalogRefreshCase.UpdatedDlc)]
    [InlineData(CatalogRefreshCase.NewRecentlyPlayedGame)]
    public async Task PrefillRun_RefreshesUpdatedDetailsAndRecentGames(CatalogRefreshCase scenario)
    {
        List<uint> recentAppIds = new() { PrimaryAppId };
        using var harness = new ManagerHarness(
            steamCatalog: true,
            manifestDownload: _ => Task.FromResult(OneChunkManifest()),
            requestOwnedGamesAsync: scenario == CatalogRefreshCase.NewRecentlyPlayedGame
                ? _ => Task.FromResult(BuildOwnedGamesResponse(recentAppIds))
                : null);

        if (scenario == CatalogRefreshCase.NewRecentlyPlayedGame)
        {
            harness.Session._steamId = new SteamID(76561198000000000UL);
            harness.Pics!.AddGame(PrimaryAppId);
            harness.Pics.AddGame(SecondaryAppId);
        }
        else if (scenario == CatalogRefreshCase.UpdatedDlc)
        {
            harness.Pics!.AddGameWithDlc(PrimaryAppId, SecondaryAppId);
        }
        else
        {
            harness.Pics!.AddGame(PrimaryAppId);
        }

        StatusData status = await harness.StatusAsync();
        CommandRequest firstRun = scenario == CatalogRefreshCase.NewRecentlyPlayedGame
            ? CreateRecentPrefillRequest(status, "[]")
            : harness.PrefillRequest(status, PrimaryAppId);

        CommandResponse firstAccepted = await InvokeAsync(harness.Commands, firstRun);
        Assert.True(firstAccepted.Success, firstAccepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        RunSnapshot firstSnapshot = harness.Owner.GetOperation(firstRun.Id)!;
        Assert.Equal("completed", firstSnapshot.State);
        Assert.Equal(1, firstSnapshot.CompletedApps);

        ulong oldBaseManifest = harness.Catalog.LoadedAppInfos[PrimaryAppId].Depots
            .Single(depot => depot.DepotId == PrimaryDepotId).ManifestId!.Value;
        ulong oldSecondaryManifest = scenario == CatalogRefreshCase.UpdatedDlc
            ? harness.Catalog.LoadedAppInfos[SecondaryAppId].Depots.Single().ManifestId!.Value
            : 0;

        if (scenario == CatalogRefreshCase.UpdatedBaseGame)
        {
            harness.Pics.AddGame(PrimaryAppId);
            string cached = BuildCachedDepotsJson((PrimaryDepotId, oldBaseManifest));
            CommandRequest secondRun = harness.PrefillRequest(status, PrimaryAppId);
            secondRun.Parameters!["force"] = "false";
            secondRun.Parameters["cachedDepots"] = cached;

            CommandResponse secondAccepted = await InvokeAsync(harness.Commands, secondRun);
            Assert.True(secondAccepted.Success, secondAccepted.Error);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

            RunSnapshot secondSnapshot = harness.Owner.GetOperation(secondRun.Id)!;
            Assert.True(
                secondSnapshot.CompletedApps == 1 && secondSnapshot.CachedApps == 0 && harness.Chunks.Requests == 2,
                $"Run 2 used cached details for updated game {PrimaryAppId}: completed={secondSnapshot.CompletedApps}, cached={secondSnapshot.CachedApps}, chunkRequests={harness.Chunks.Requests}");
            return;
        }

        if (scenario == CatalogRefreshCase.UpdatedDlc)
        {
            harness.Pics.AddGameWithDlc(PrimaryAppId, SecondaryAppId);
            string cached = BuildCachedDepotsJson((PrimaryDepotId, oldBaseManifest), (SecondaryDepotId, oldSecondaryManifest));
            CommandRequest secondRun = harness.PrefillRequest(status, PrimaryAppId);
            secondRun.Parameters!["force"] = "false";
            secondRun.Parameters["cachedDepots"] = cached;

            CommandResponse secondAccepted = await InvokeAsync(harness.Commands, secondRun);
            Assert.True(secondAccepted.Success, secondAccepted.Error);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

            PrefillPage page = Assert.IsType<PrefillPage>((await InvokeAsync(harness.Commands, new CommandRequest
            {
                Type = "get-operation",
                Parameters = new Dictionary<string, string>
                {
                    ["operationId"] = secondRun.Id,
                    ["daemonInstanceId"] = status.DaemonInstanceId!
                }
            })).Data);
            DepotManifestUpdateInfo dlcDepot = Assert.Single(page.Items).Depots!.Single(depot => depot.DepotId == SecondaryDepotId);
            Assert.True(
                dlcDepot.ManifestId != oldSecondaryManifest,
                $"Run 2 kept old DLC manifest {oldSecondaryManifest} for DLC {SecondaryAppId} after Steam updated it");
            return;
        }

        recentAppIds = new List<uint> { PrimaryAppId, SecondaryAppId };
        CommandRequest secondRecentRun = CreateRecentPrefillRequest(status, BuildCachedDepotsJson((PrimaryDepotId, oldBaseManifest)));
        CommandResponse secondRecentAccepted = await InvokeAsync(harness.Commands, secondRecentRun);
        Assert.True(secondRecentAccepted.Success, secondRecentAccepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        RunSnapshot secondRecentSnapshot = harness.Owner.GetOperation(secondRecentRun.Id)!;
        Assert.True(
            secondRecentSnapshot.CompletedApps == 1 && harness.Chunks.Requests == 2,
            $"Run 2 reused the previous recently played list and skipped game {SecondaryAppId}: completed={secondRecentSnapshot.CompletedApps}, cached={secondRecentSnapshot.CachedApps}, chunkRequests={harness.Chunks.Requests}");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(MissingAppCase.PrefillSelectedGame)]
    [InlineData(MissingAppCase.PrefillOwnedDlc)]
    [InlineData(MissingAppCase.EstimateSelectedGame)]
    [InlineData(MissingAppCase.CacheCheckSelectedGame)]
    [InlineData(MissingAppCase.LibraryOwnedGame)]
    [InlineData(MissingAppCase.PrefillUnownedGame)]
    public async Task CompleteAnswerLeavingOutAnApp_CostsOnlyThatApp(MissingAppCase scenario)
    {
        using var harness = new ManagerHarness(
            steamCatalog: true,
            manifestDownload: _ => Task.FromResult(OneChunkManifest()));

        if (scenario == MissingAppCase.PrefillOwnedDlc)
        {
            harness.Pics!.AddGameWithDlc(PrimaryAppId, SecondaryAppId);
        }
        else
        {
            harness.Pics!.AddGame(PrimaryAppId);
            harness.Pics.AddGame(SecondaryAppId);
        }

        if (scenario == MissingAppCase.PrefillUnownedGame)
        {
            harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(SecondaryAppId);
        }

        harness.Pics.Complete = true;
        harness.Pics.OmitAppId = SecondaryAppId;

        if (scenario is MissingAppCase.PrefillSelectedGame or MissingAppCase.PrefillOwnedDlc or MissingAppCase.PrefillUnownedGame)
        {
            StatusData status = await harness.StatusAsync();
            CommandRequest request = harness.PrefillRequest(status, PrimaryAppId);
            if (scenario != MissingAppCase.PrefillOwnedDlc)
            {
                request.Parameters!["appIds"] = $"[{SecondaryAppId},{PrimaryAppId}]";
            }

            CommandResponse accepted = await InvokeAsync(harness.Commands, request);
            Assert.True(accepted.Success, accepted.Error);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

            RunSnapshot operation = harness.Owner.GetOperation(request.Id)!;
            // The game without its details, or with a DLC without them, fails on its own.  An app the account does not own is skipped.
            (string state, int completed, int failed) = scenario switch
            {
                MissingAppCase.PrefillSelectedGame => ("failed", 1, 1),
                MissingAppCase.PrefillOwnedDlc => ("failed", 0, 1),
                _ => ("completed", 1, 0)
            };
            Assert.True(
                operation.State == state && operation.CompletedApps == completed && operation.FailedApps == failed && harness.Chunks.Requests == 1,
                $"{scenario}: Steam returned a complete answer omitting {SecondaryAppId}, yet run ended state={operation.State}, reason={operation.Reason}, completed={operation.CompletedApps}, chunkRequests={harness.Chunks.Requests}");
            return;
        }

        if (scenario == MissingAppCase.EstimateSelectedGame)
        {
            List<AppStatus>? statuses = null;
            Exception? failure = await Record.ExceptionAsync(async () =>
                statuses = await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { SecondaryAppId, PrimaryAppId }));
            Assert.True(
                failure == null && statuses != null && statuses.Any(item => item.AppId == PrimaryAppId),
                $"{scenario}: estimate failed instead of skipping missing app {SecondaryAppId}: {failure?.GetType().Name}: {failure?.Message}");
            return;
        }

        if (scenario == MissingAppCase.CacheCheckSelectedGame)
        {
            CacheStatusResult? result = null;
            Exception? failure = await Record.ExceptionAsync(async () =>
                result = await harness.Manager.CheckCacheStatusAsync(
                    new List<CachedDepotInput>(),
                    appIds: new List<uint> { SecondaryAppId, PrimaryAppId },
                    scope: new List<CacheAppScope>
                    {
                        new() { AppId = SecondaryAppId, Authority = CacheAuthority.Empty },
                        new() { AppId = PrimaryAppId, Authority = CacheAuthority.Empty }
                    },
                    version: 2));
            Assert.True(
                failure == null && result != null && result.Apps.Any(item => item.AppId == PrimaryAppId && item.Outcome == CacheOutcome.Outdated),
                $"{scenario}: cache check failed instead of skipping missing app {SecondaryAppId}: {failure?.GetType().Name}: {failure?.Message}");
            return;
        }

        List<AppInfo>? library = null;
        Exception? libraryFailure = await Record.ExceptionAsync(async () =>
            library = await harness.Manager.GetAllAvailableAppsAsync());
        Assert.True(
            libraryFailure == null && library != null && library.Any(item => item.AppId == PrimaryAppId),
            $"{scenario}: library load failed instead of skipping missing app {SecondaryAppId}: {libraryFailure?.GetType().Name}: {libraryFailure?.Message}");
    }

    internal static CommandRequest CreateRecentPrefillRequest(StatusData status, string cachedDepotsJson) => new()
    {
        Id = Guid.NewGuid().ToString("D"),
        Type = "prefill",
        Parameters = new Dictionary<string, string>
        {
            ["protocolVersion"] = "2",
            ["daemonInstanceId"] = status.DaemonInstanceId!,
            ["recent"] = "true",
            ["force"] = "false",
            ["maxConcurrency"] = "1",
            ["cachedDepots"] = cachedDepotsJson
        }
    };

    internal static string BuildCachedDepotsJson(params (uint DepotId, ulong ManifestId)[] depots) =>
        "[" + string.Join(",", depots.Select(depot =>
            $"{{\"depotId\":{depot.DepotId.ToString(CultureInfo.InvariantCulture)},\"manifestId\":\"{depot.ManifestId.ToString(CultureInfo.InvariantCulture)}\"}}")) + "]";

    private static SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response> BuildOwnedGamesResponse(IEnumerable<uint> appIds)
    {
        var body = new CPlayer_GetOwnedGames_Response();
        foreach (uint appId in appIds)
        {
            body.games.Add(new CPlayer_GetOwnedGames_Response.Game { appid = (int)appId, playtime_2weeks = 120 });
        }
        return CreateServiceMethodResponse(body);
    }

    internal static SteamUnifiedMessages.ServiceMethodResponse<T> CreateServiceMethodResponse<T>(T body, EResult result = EResult.OK) where T : ProtoBuf.IExtensible, new()
    {
        Type responseType = typeof(SteamUnifiedMessages.ServiceMethodResponse<T>);
        var response = (SteamUnifiedMessages.ServiceMethodResponse<T>)RuntimeHelpers.GetUninitializedObject(responseType);
        responseType.GetField("<Result>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(response, result);
        responseType.GetField("<Body>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(response, body);
        return response;
    }
}
