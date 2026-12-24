using LancachePrefill.Common;
using SteamPrefill.Api;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class SharedDepotAndPickerRefreshTests
{
    private const uint PrimaryAppId = 4300;
    private const uint SharedAppId = 4310;
    private const uint SharedDepotId = 4311;

    [Fact(Timeout = 60_000)]
    public async Task SharedDepotUpdatedBetweenRuns_DownloadsNewVersionInsteadOfReportingUpToDate()
    {
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGameWithSharedDepot(PrimaryAppId, SharedAppId, SharedDepotId);

        StatusData status = await harness.StatusAsync();
        CommandRequest firstRun = harness.PrefillRequest(status, PrimaryAppId);
        CommandResponse firstAccepted = await InvokeAsync(harness.Commands, firstRun);
        Assert.True(firstAccepted.Success, firstAccepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        RunSnapshot firstSnapshot = harness.Owner.GetOperation(firstRun.Id)!;
        Assert.Equal("completed", firstSnapshot.State);
        Assert.Equal(1, firstSnapshot.CompletedApps);

        ulong oldSharedManifest = harness.Catalog.LoadedAppInfos[SharedAppId].Depots
            .Single(depot => depot.DepotId == SharedDepotId).ManifestId!.Value;

        harness.Pics.AddGameWithSharedDepot(PrimaryAppId, SharedAppId, SharedDepotId);
        CommandRequest secondRun = harness.PrefillRequest(status, PrimaryAppId);
        secondRun.Parameters!["force"] = "false";
        secondRun.Parameters["cachedDepots"] = PrefillCatalogAndMissingAppTests.BuildCachedDepotsJson((SharedDepotId, oldSharedManifest));

        CommandResponse secondAccepted = await InvokeAsync(harness.Commands, secondRun);
        Assert.True(secondAccepted.Success, secondAccepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        RunSnapshot secondSnapshot = harness.Owner.GetOperation(secondRun.Id)!;
        Assert.True(
            secondSnapshot.CompletedApps == 1 && secondSnapshot.CachedApps == 0 && harness.Chunks.Requests == 2,
            $"Run 2 used cached manifest {oldSharedManifest} for shared depot {SharedDepotId} owned by {SharedAppId}: completed={secondSnapshot.CompletedApps}, cached={secondSnapshot.CachedApps}, chunkRequests={harness.Chunks.Requests}");
    }

    [Fact(Timeout = 60_000)]
    public async Task GameReleasedAfterFirstLibraryLoad_AppearsInNextPickerList()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        harness.Pics!.AddGame(PrimaryAppId, "unavailable");

        List<AppInfo> firstList = await harness.Manager.GetAllAvailableAppsAsync();
        Assert.DoesNotContain(firstList, app => app.AppId == PrimaryAppId);

        harness.Pics.AddGame(PrimaryAppId);
        List<AppInfo> secondList = await harness.Manager.GetAllAvailableAppsAsync();
        Assert.True(
            secondList.Any(app => app.AppId == PrimaryAppId),
            $"Owned game {PrimaryAppId} stayed out of the next picker list after Steam changed it from unavailable to released");
    }
}
