using System.Globalization;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Enums;
using Xunit;
using OperatingSystem = SteamPrefill.Models.Enums.OperatingSystem;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class UnknownAppValuesTests
{
    private const uint UnknownOsAppId = 9101;
    private const uint MixedOsAppId = 9102;
    private const uint UnknownLanguageAppId = 9103;
    private const uint MixedLanguageAppId = 9104;
    private const uint BadCategoryAppId = 9105;
    private const uint NormalAppId = 9106;

    [Fact(Timeout = 30_000)]
    public async Task UnknownDepotValuesAndCategory_DoNotBreakLibraryLoadAndSkipUnmatchedDepots()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        var console = new TestConsole();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddApp(UnknownOsAppId, BuildGameKeyValues("Unknown OS Game", 9201, osList: "harmonyos", language: "english"));
        catalog.AddApp(MixedOsAppId, BuildGameKeyValues("Mixed OS Game", 9202, osList: "windows,harmonyos", language: "english"));
        catalog.AddApp(UnknownLanguageAppId, BuildGameKeyValues("Unknown Language Game", 9203, osList: "windows", language: "klingon"));
        catalog.AddApp(MixedLanguageAppId, BuildGameKeyValues("Mixed Language Game", 9204, osList: "windows", language: "english,klingon"));
        catalog.AddApp(BadCategoryAppId, BuildGameKeyValues("Bad Category Game", 9205, osList: "windows", language: "english", categoryKeys: ["category_experimental", "category_2"]));
        catalog.AddApp(NormalAppId, BuildGameKeyValues("Normal Game", 9206, osList: "windows", language: "english"));

        AppInfoHandler appHandler = catalog.CreateHandler(console);
        var depotHandler = new DepotHandler(console, session, appHandler, null);
        var windowsEnglish = new DownloadArguments
        {
            OperatingSystems = [OperatingSystem.Windows],
            Language = Language.English
        };

        var failures = new List<string>();
        var allIds = new List<uint>
        {
            UnknownOsAppId,
            MixedOsAppId,
            UnknownLanguageAppId,
            MixedLanguageAppId,
            BadCategoryAppId,
            NormalAppId
        };

        Exception? bulkLoadException = await Record.ExceptionAsync(() => appHandler.RetrieveAppMetadataAsync(allIds));
        if (bulkLoadException != null)
        {
            failures.Add($"Loading all owned games failed with {bulkLoadException.GetType().Name}: {bulkLoadException.Message}");
        }
        else
        {
            List<AppInfo> available = await appHandler.GetAvailableGamesByIdAsync(allIds);
            if (!available.Any(app => app.AppId == NormalAppId))
            {
                failures.Add("Normal owned game was missing from available games after bulk load.");
            }
        }

        await CheckDepotCaseAsync(session, catalog, console, windowsEnglish, UnknownOsAppId, expectIncluded: false, "unknown OS only", failures);
        await CheckDepotCaseAsync(session, catalog, console, windowsEnglish, MixedOsAppId, expectIncluded: true, "mixed known and unknown OS", failures);
        await CheckDepotCaseAsync(session, catalog, console, windowsEnglish, UnknownLanguageAppId, expectIncluded: false, "unknown language only", failures);
        await CheckDepotCaseAsync(session, catalog, console, windowsEnglish, MixedLanguageAppId, expectIncluded: true, "mixed known and unknown language", failures);

        AppInfoHandler categoryHandler = catalog.CreateHandler(console);
        Exception? categoryException = await Record.ExceptionAsync(() => categoryHandler.RetrieveAppMetadataAsync([BadCategoryAppId]));
        if (categoryException != null)
        {
            failures.Add($"Non-numeric category failed with {categoryException.GetType().Name}: {categoryException.Message}");
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    // Steam names the app that lends the depot as unknown, so nothing says how large that depot is.
    // A run without another depot has nothing to download, and no answer of Steam is missing, so it skips the game.
    [Theory(Timeout = 60_000)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GameWithADepotOfAnUnknownApp_ShowsTheSizeOfItsOtherDepotsOrNone(bool hasAnotherDepot)
    {
        const uint unknownApp = 9300;
        using var harness = new ConcurrentPrefillTests.ManagerHarness(steamCatalog: true,
            manifestDownload: _ => Task.FromResult(ConcurrentPrefillTests.OneChunkManifest()));
        KeyValue game = BuildGameKeyValues("Normal Game", 9206, osList: "windows", language: "english");
        if (!hasAnotherDepot)
        {
            game["depots"].Children.Clear();
        }
        game["depots"].Children.Add(new KeyValue($"{unknownApp + 1}") { Children = { new KeyValue("depotfromapp", $"{unknownApp}") } });
        harness.Pics!.AddApp(NormalAppId, game);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.Add(unknownApp);
        foreach (string field in new[] { "_requestProductsAsync", "_requestHashesAsync" })
        {
            DaemonReliabilityTests.PrivateField(harness.Catalog, field).SetValue(harness.Catalog, async (List<SteamApps.PICSRequest> requests) =>
            {
                AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet answer = await harness.Pics.ProductsAsync(requests);
                typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.UnknownApps))!
                    .SetValue(answer.Results!.Single(), new System.Collections.ObjectModel.ReadOnlyCollection<uint>(
                        requests.Select(request => request.ID).Where(id => id == unknownApp).ToArray()));
                return answer;
            });
        }

        AppStatus size = Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync([NormalAppId]));
        AppCacheStatus check = Assert.Single((await harness.Manager.CheckCacheStatusAsync([], appIds: [NormalAppId],
            scope: [new CacheAppScope { AppId = NormalAppId, Authority = CacheAuthority.Empty }], version: 2)).Apps);
        PrefillPage run = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, NormalAppId);

        Assert.Equal(hasAnotherDepot ? (3L, null, false) : (0L, "size-failed", false), (size.DownloadSize, size.UnavailableReasonCode, size.IsUnsupportedOs));
        Assert.Equal(hasAnotherDepot ? (CacheOutcome.Outdated, null) : (CacheOutcome.Unknown, (CacheReason?)CacheReason.InspectionFailed), (check.Outcome, check.Reason));
        Assert.Equal(("completed", hasAnotherDepot ? "completed" : "skipped", null), (run.Operation.State, Assert.Single(run.Items).Result, Assert.Single(run.Items).Reason));
    }

    private static async Task CheckDepotCaseAsync(
        Steam3Session session,
        ConcurrentPrefillTests.PicsCatalog catalog,
        TestConsole console,
        DownloadArguments args,
        uint appId,
        bool expectIncluded,
        string label,
        List<string> failures)
    {
        AppInfoHandler handler = catalog.CreateHandler(console);
        Exception? loadError = await Record.ExceptionAsync(() => handler.RetrieveAppMetadataAsync([appId]));
        if (loadError != null)
        {
            failures.Add($"App {appId} ({label}) failed to load with {loadError.GetType().Name}: {loadError.Message}");
            return;
        }

        var depotFilter = new DepotHandler(console, session, handler, null);
        AppInfo loaded = await handler.GetAppInfoAsync(appId);
        (List<DepotInfo> filtered, _) = await depotFilter.FilterDepotsToDownloadAsync(args, loaded.Depots);
        if ((filtered.Count == 1) != expectIncluded)
        {
            failures.Add($"App {appId} ({label}): expected depot count {(expectIncluded ? 1 : 0)}, got {filtered.Count}.");
        }

        List<DepotInfo> copiedDepots = loaded.Depots.Select(depot => new DepotInfo(depot)).ToList();
        (List<DepotInfo> filteredCopied, _) = await depotFilter.FilterDepotsToDownloadAsync(args, copiedDepots);
        if ((filteredCopied.Count == 1) != expectIncluded)
        {
            failures.Add($"App {appId} ({label}, copied depot): expected depot count {(expectIncluded ? 1 : 0)}, got {filteredCopied.Count}.");
        }
    }

    internal static KeyValue BuildGameKeyValues(
        string name,
        uint depotId,
        string osList,
        string language,
        string[]? categoryKeys = null)
    {
        var common = new KeyValue("common")
        {
            Children =
            {
                new KeyValue("type", "game"),
                new KeyValue("name", name)
            }
        };
        if (categoryKeys != null)
        {
            var category = new KeyValue("category");
            foreach (string key in categoryKeys)
            {
                category.Children.Add(new KeyValue(key, "1"));
            }
            common.Children.Add(category);
        }

        var depot = new KeyValue(depotId.ToString(CultureInfo.InvariantCulture))
        {
            Children =
            {
                new KeyValue("config")
                {
                    Children =
                    {
                        new KeyValue("oslist", osList),
                        new KeyValue("language", language)
                    }
                },
                new KeyValue("manifests")
                {
                    Children =
                    {
                        new KeyValue("public")
                        {
                            Children =
                            {
                                new KeyValue("gid", "1234567890")
                            }
                        }
                    }
                }
            }
        };

        return new KeyValue("appinfo")
        {
            Children =
            {
                common,
                new KeyValue("depots") { Children = { depot } }
            }
        };
    }
}
