using System.Globalization;
using Spectre.Console.Testing;
using SteamKit2;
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
        List<DepotInfo> filtered = await depotFilter.FilterDepotsToDownloadAsync(args, loaded.Depots);
        if ((filtered.Count == 1) != expectIncluded)
        {
            failures.Add($"App {appId} ({label}): expected depot count {(expectIncluded ? 1 : 0)}, got {filtered.Count}.");
        }

        List<DepotInfo> copiedDepots = loaded.Depots.Select(depot => new DepotInfo(depot)).ToList();
        List<DepotInfo> filteredCopied = await depotFilter.FilterDepotsToDownloadAsync(args, copiedDepots);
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
