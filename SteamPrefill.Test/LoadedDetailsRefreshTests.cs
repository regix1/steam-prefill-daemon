using LancachePrefill.Common;
using SteamPrefill.Api;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class LoadedDetailsRefreshTests
{
    private const uint GameId = 4600;
    private const uint LinkedAppId = 4610;
    private const uint DepotId = LinkedAppId + 1;

    // The manifest of a linked depot stands in another app's details, so a cache check reads that app again too.
    [Fact(Timeout = 60_000)]
    public async Task UpdatedLinkedApp_IsOutdatedInACacheCheck()
    {
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGameWithSharedDepot(GameId, LinkedAppId, DepotId);
        await harness.Manager.GetAllAvailableAppsAsync();
        ulong oldManifest = harness.Catalog.LoadedAppInfos[LinkedAppId].Depots.Single().ManifestId!.Value;

        harness.Pics.AddGameWithSharedDepot(GameId, LinkedAppId, DepotId);
        CacheStatusResult result = await harness.Manager.CheckCacheStatusAsync(
            new List<CachedDepotInput> { new() { AppId = GameId, DepotId = DepotId, ManifestId = oldManifest } },
            appIds: new List<uint> { GameId },
            scope: new List<CacheAppScope> { new() { AppId = GameId, Authority = CacheAuthority.Snapshot } },
            version: 2);

        AppCacheStatus status = Assert.Single(result.Apps);
        Assert.True(status.Outcome == CacheOutcome.Outdated,
            $"the linked app got a new manifest, but the cache check answered {status.Outcome} ({status.Reason})");
    }
}
