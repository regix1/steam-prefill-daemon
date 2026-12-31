using Moq;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Enums;
using Xunit;
using OperatingSystem = SteamPrefill.Models.Enums.OperatingSystem;

namespace SteamPrefill.Test
{
    [Collection("SteamAccountFile")]
    public sealed class DepotHandlerTests
    {
        private readonly DepotHandler _depotHandler;
        private readonly Mock<AppInfoHandler> _appInfoHandlerMock;

        public DepotHandlerTests()
        {
            Steam3Session steam3 = new Steam3Session(null);
            // User will always have access to every depot
            steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(123);
            // User will always have access to this app
            steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);

            // Setting up a "valid" app info object
            var appKeyValues = new KeyValue
            {
                Children =
                {
                    new KeyValue("common")
                    {
                        Children = { new KeyValue("type", "game") }
                    }
                }
            };
            _appInfoHandlerMock = new Mock<AppInfoHandler>(null, null, null);
            _appInfoHandlerMock.Setup(e => e.GetAppInfoAsync(
                                   It.IsAny<uint>(),
                                   It.IsAny<CancellationToken>()))
                               .Returns(Task.FromResult(new AppInfo(steam3, 222, appKeyValues)));

            _depotHandler = new DepotHandler(new TestConsole(), steam3, _appInfoHandlerMock.Object, null);
        }

        [Fact]
        public async Task UserDoesNotHaveDepotAccess_DepotIsFiltered()
        {
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 777, ManifestId = 55 }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments(), depotList);
            // Since the user has no access to any depots, we should expect this result to be empty
            Assert.Empty(filteredDepots);
        }

        [Fact]
        public async Task DepotHasNoMetadata_DepotIsIncluded()
        {
            var depotList = new List<DepotInfo>
            {
                // Depot is being setup without metadata
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555 }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments(), depotList);
            // Since the depot has no metadata, it should always be included
            Assert.Single(filteredDepots);
        }

        [Fact]
        public async Task OperatingSystemDoesntMatch_DepotIsNotIncluded()
        {
            // Depot is for macos only
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222)
                {
                    DepotId = 123,
                    ManifestId = 5555,
                    SupportedOperatingSystems = new List<OperatingSystem> { OperatingSystem.MacOS }
                }
            };

            var downloadArguments = new DownloadArguments { OperatingSystems = new List<OperatingSystem> { OperatingSystem.Windows } };
            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(downloadArguments, depotList);

            // We are only interested in windows depots, so we should expect the depot to be filtered
            Assert.Empty(filteredDepots);
        }

        [Theory]
        [InlineData("windows", "windows")]
        [InlineData("windows linux", "linux")]
        [InlineData("linux", "windows linux")]
        public async Task OperatingSystemMatches_DepotIsIncluded(string supportedOS, string downloadOS)
        {
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222)
                {
                    DepotId = 123,
                    ManifestId = 5555,
                    SupportedOperatingSystems = supportedOS.Split(" ").Select(e => OperatingSystem.FromValue(e)).ToList()
                }
            };

            var downloadArguments = new DownloadArguments
            {
                OperatingSystems = downloadOS.Split(" ").Select(e => OperatingSystem.FromValue(e)).ToList()
            };
            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(downloadArguments, depotList);
            Assert.Single(filteredDepots);
        }


        [Fact]
        public async Task ArchitectureDoesntMatch_DepotIsNotIncluded()
        {
            // Depot is for 64 bit only
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555, Architecture = Architecture.x64 }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments { Architecture = Architecture.x86 }, depotList);
            // We are only interested in 32 bit depots, so we should expect the depot to be filtered
            Assert.Empty(filteredDepots);
        }

        [Fact]
        public async Task ArchitectureMatches_DepotIsIncluded()
        {
            // Depot is for 64 bit only
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555, Architecture = Architecture.x64 }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments { Architecture = Architecture.x64 }, depotList);
            // Since we want 64 bit depots, then we should expect the depot to be included
            Assert.Single(filteredDepots);
        }

        [Fact]
        public async Task LanguageDoesntMatch_DepotIsNotIncluded()
        {
            // Depot is for spanish
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555, Languages = new List<Language> { Language.Spanish } }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments { Language = Language.English }, depotList);
            // We are only interested in english depots, so we should expect the depot to be filtered
            Assert.Empty(filteredDepots);
        }

        [Fact]
        public async Task LanguageMatches_DepotIsIncluded()
        {
            // Depot is for english
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555, Languages = new List<Language> { Language.English } }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments { Language = Language.English }, depotList);
            // Since we want english depots, then we should expect the depot to be included
            Assert.Single(filteredDepots);
        }

        [Fact]
        public async Task LowViolenceDepots_AreFiltered()
        {
            var depotList = new List<DepotInfo>
            {
                new DepotInfo(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555, LowViolence = true }
            };

            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments(), depotList);
            // Low violence depots should be expected to be filtered.
            Assert.Empty(filteredDepots);
        }

        [Fact]
        public async Task FilteringDepots_PropagatesCallerCancellation()
        {
            var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _appInfoHandlerMock.Setup(e => e.GetAppInfoAsync(
                                   It.IsAny<uint>(),
                                   It.IsAny<CancellationToken>()))
                               .Returns(async (uint _, CancellationToken token) =>
                               {
                                   requestStarted.TrySetResult();
                                   await Task.Delay(Timeout.InfiniteTimeSpan, token);
                                   throw new InvalidOperationException("The canceled app-info request unexpectedly resumed.");
                               });
            using var cancellation = new CancellationTokenSource();

            var filterTask = _depotHandler.FilterDepotsToDownloadAsync(
                new DownloadArguments(),
                new List<DepotInfo>
                {
                    new(new KeyValue("0"), 222) { DepotId = 123, ManifestId = 5555 }
                },
                cancellation.Token);
            await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => filterTask);
        }

        [Fact]
        public void EmptyDepotList_ReportsUpToDate()
        {
            // An empty required set cannot prove that the app's current content was downloaded.
            Assert.False(_depotHandler.AppIsUpToDate(new List<DepotInfo>()));
        }

        [Fact]
        public void ManifestlessSelfLinkedDepot_IsInvalid()
        {
            var depotKey = new KeyValue("123")
            {
                Children = { new KeyValue("depotfromapp", "123") }
            };

            Assert.True(new DepotInfo(depotKey, 222).IsInvalidDepot);
        }

        [Fact]
        public void ExplicitlyEmptyPublicManifest_IsInvalid()
        {
            var depotKey = new KeyValue("1770480")
            {
                Children =
                {
                    new KeyValue("dlcappid", "1770480"),
                    new KeyValue("manifests")
                    {
                        Children =
                        {
                            new KeyValue("public")
                            {
                                Children =
                                {
                                    new KeyValue("gid", "2836902461265788005"),
                                    new KeyValue("size", "0"),
                                    new KeyValue("download", "0")
                                }
                            }
                        }
                    }
                }
            };

            Assert.True(new DepotInfo(depotKey, 1770480).IsInvalidDepot);
        }

        [Fact]
        public void VtolDlcDepot_UsesDlcAppForManifestAndLicense()
        {
            var depotKey = new KeyValue("1770480")
            {
                Children =
                {
                    new KeyValue("dlcappid", "1770480"),
                    new KeyValue("manifests")
                    {
                        Children = { new KeyValue("public", "2836902461265788005") }
                    }
                }
            };
            var depot = new DepotInfo(depotKey, 1770480);
            depot.AttachToParentApp(667970, 1770480);

            Assert.False(depot.IsInvalidDepot);
            Assert.Equal(1770480U, depot.SourceAppId);
            Assert.Equal(1770480U, depot.ManifestRequestAppId);
            Assert.Equal(1770480U, depot.LicenseAppId);
            Assert.Equal(667970U, depot.ParentAppId);
            Assert.DoesNotContain(1770480UL, ExcludedDepots.Ids);
        }

        [Fact]
        public async Task DlcDepotWithSelfLinkedDepotFromApp_IsAttachedToTheBaseGame()
        {
            var steam3 = new Steam3Session(null);
            steam3.LicenseManager._userLicenses.OwnedAppIds.Add(1770480);
            var baseGameKeyValues = new KeyValue
            {
                Children =
                {
                    new KeyValue("common")
                    {
                        Children =
                        {
                            new KeyValue("type", "game"),
                            new KeyValue("listofdlc", "1770480")
                        }
                    }
                }
            };
            var dlcKeyValues = new KeyValue
            {
                Children =
                {
                    new KeyValue("common") { Children = { new KeyValue("type", "dlc") } },
                    new KeyValue("depots")
                    {
                        Children =
                        {
                            new KeyValue("1770480")
                            {
                                Children =
                                {
                                    new KeyValue("depotfromapp", "1770480"),
                                    new KeyValue("dlcappid", "1770480"),
                                    new KeyValue("manifests")
                                    {
                                        Children = { new KeyValue("public", "2836902461265788005") }
                                    }
                                }
                            }
                        }
                    }
                }
            };
            var appInfoHandler = new AppInfoHandler(new TestConsole(), steam3, steam3.LicenseManager);
            var baseGame = new AppInfo(steam3, 667970, baseGameKeyValues);
            appInfoHandler.LoadedAppInfos.TryAdd(667970, baseGame);
            appInfoHandler.LoadedAppInfos.TryAdd(1770480, new AppInfo(steam3, 1770480, dlcKeyValues));

            await appInfoHandler.FetchDlcAppInfoAsync(CancellationToken.None);

            var attachedDepot = Assert.Single(baseGame.Depots);
            Assert.Equal(1770480u, attachedDepot.ManifestRequestAppId);
            Assert.Equal(1770480u, attachedDepot.LicenseAppId);
        }

        [Fact]
        public async Task DlcDepotFromSteamMetadata_IsAttachedToTheBaseGame()
        {
            var steam3 = new Steam3Session(null);
            steam3.LicenseManager._userLicenses.OwnedAppIds.Add(1770480);
            var baseGameKeyValues = new KeyValue
            {
                Children =
                {
                    new KeyValue("common") { Children = { new KeyValue("type", "game") } },
                    new KeyValue("extended") { Children = { new KeyValue("listofdlc", "1770480") } }
                }
            };
            var dlcKeyValues = new KeyValue
            {
                Children =
                {
                    new KeyValue("common") { Children = { new KeyValue("type", "dlc") } },
                    new KeyValue("depots")
                    {
                        Children =
                        {
                            new KeyValue("1770480")
                            {
                                Children =
                                {
                                    new KeyValue("dlcappid", "1770480"),
                                    new KeyValue("manifests")
                                    {
                                        Children = { new KeyValue("public", "2836902461265788005") }
                                    }
                                }
                            }
                        }
                    }
                }
            };
            var appInfoHandler = new AppInfoHandler(new TestConsole(), steam3, steam3.LicenseManager);
            var baseGame = new AppInfo(steam3, 667970, baseGameKeyValues);
            appInfoHandler.LoadedAppInfos.TryAdd(667970, baseGame);
            appInfoHandler.LoadedAppInfos.TryAdd(1770480, new AppInfo(steam3, 1770480, dlcKeyValues));

            await appInfoHandler.FetchDlcAppInfoAsync(CancellationToken.None);

            // The base game is found through the DLC list, none of these ids are handed to the depot by the test
            var attachedDepot = Assert.Single(baseGame.Depots);
            Assert.Equal(1770480U, attachedDepot.DepotId);
            Assert.Equal(1770480U, attachedDepot.SourceAppId);
            Assert.Equal(1770480U, attachedDepot.ManifestRequestAppId);
            Assert.Equal(1770480U, attachedDepot.LicenseAppId);
        }

        [Fact]
        public void SharedDlcDepot_UsesLinkedAppForManifestAndDlcAppForLicense()
        {
            var depotKey = new KeyValue("123")
            {
                Children =
                {
                    new KeyValue("depotfromapp", "333"),
                    new KeyValue("dlcappid", "444")
                }
            };
            var depot = new DepotInfo(depotKey, 222) { ManifestId = 555 };

            Assert.Equal(333U, depot.ManifestRequestAppId);
            Assert.Equal(444U, depot.LicenseAppId);
        }

        [Fact]
        public async Task UserDoesNotOwnDlcApp_DepotIsFiltered()
        {
            var depotKey = new KeyValue("123")
            {
                Children = { new KeyValue("dlcappid", "444") }
            };
            (List<DepotInfo> filteredDepots, _) = await _depotHandler.FilterDepotsToDownloadAsync(
                new DownloadArguments(),
                new List<DepotInfo> { new DepotInfo(depotKey, 222) { ManifestId = 5555 } });

            Assert.Empty(filteredDepots);
        }

        [Fact]
        public async Task LinkedDepotWithoutMatchingManifest_IsRemovedWithoutDroppingValidDepots()
        {
            var depotKey = new KeyValue("123")
            {
                Children = { new KeyValue("depotfromapp", "333") }
            };
            var validDepot = new DepotInfo(new KeyValue("0"), 222) { DepotId = 456, ManifestId = 789 };
            var depots = new List<DepotInfo> { validDepot, new DepotInfo(depotKey, 222) };

            await _depotHandler.BuildLinkedDepotInfoAsync(depots);

            Assert.Single(depots);
            Assert.Same(validDepot, depots[0]);
        }

        [Fact]
        public async Task DepotWithAnEmptySystemList_IsIncluded()
        {
            var config = new KeyValue("config") { Children = { new KeyValue("oslist", "") } };
            var depot = new DepotInfo(new KeyValue("123") { Children = { config } }, 222) { ManifestId = 5555 };

            Assert.Single((await _depotHandler.FilterDepotsToDownloadAsync(new DownloadArguments(), new List<DepotInfo> { depot })).Depots);
        }

        // Steam sends no details for one lending app and names the other as unknown.
        [Theory(Timeout = 30_000)]
        [InlineData(true)]
        [InlineData(false)]
        public async Task DepotOfAnAppWithoutDetails_IsSkippedOnlyWhenItWouldBeDownloaded(bool hasItsOwnDepot)
        {
            const uint silentApp = 700_000;
            const uint unknownApp = 700_100;
            const uint ownDepot = 700_200;
            using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
            var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
            catalog.AddGame(222);
            foreach (uint id in new[] { silentApp, silentApp + 1, silentApp + 2, unknownApp, unknownApp + 1, ownDepot })
            {
                session.LicenseManager._userLicenses.OwnedAppIds.Add(id);
            }
            var apps = new AppInfoHandler(new TestConsole(), session, session.LicenseManager,
                _ => Task.FromResult(AppSteamLeavesOutTests.CreateEmptyTokensCallback()),
                async requests =>
                {
                    AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet answer = await catalog.ProductsAsync(requests);
                    typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.UnknownApps))!
                        .SetValue(answer.Results!.Single(), new System.Collections.ObjectModel.ReadOnlyCollection<uint>(
                            requests.Select(request => request.ID).Where(id => id == unknownApp).ToArray()));
                    return answer;
                });
            var filter = new DepotHandler(new TestConsole(), session, apps, null);
            var depots = new List<DepotInfo>
            {
                LentDepot(silentApp + 1, silentApp, "windows"),
                LentDepot(silentApp + 2, silentApp, "linux"),
                LentDepot(unknownApp + 1, unknownApp, "windows")
            };
            if (hasItsOwnDepot)
            {
                depots.Add(new DepotInfo(new KeyValue($"{ownDepot}"), 222) { ManifestId = 5555 });
            }

            apps.StartLoad([]);
            (List<DepotInfo> kept, List<DepotInfo> skipped) = await filter.FilterDepotsToDownloadAsync(
                new DownloadArguments { OperatingSystems = new List<OperatingSystem> { OperatingSystem.Windows } }, depots);

            Assert.Equal(hasItsOwnDepot ? new[] { ownDepot } : Array.Empty<uint>(), kept.Select(depot => depot.DepotId));
            Assert.Equal(hasItsOwnDepot ? new[] { silentApp + 1 } : new[] { silentApp + 1, unknownApp + 1 }, skipped.Select(depot => depot.DepotId));
        }

        private static DepotInfo LentDepot(uint depotId, uint lendingApp, string system) => new(new KeyValue($"{depotId}")
        {
            Children =
            {
                new KeyValue("depotfromapp", $"{lendingApp}"),
                new KeyValue("config") { Children = { new KeyValue("oslist", system) } }
            }
        }, 222);

        [Fact]
        public void ReleaseDateOutsideTheCalendar_ReadsAsNoDate()
        {
            using var steam3 = new Steam3Session(null);
            var common = new KeyValue("common") { Children = { new KeyValue("original_release_date", "99999999999999") } };

            Assert.Null(new AppInfo(steam3, 222, new KeyValue { Children = { common } }).ReleaseDate);
        }

        [Fact]
        public void CategoryWithoutANumber_IsLeftOut()
        {
            using var steam3 = new Steam3Session(null);
            var category = new KeyValue("category") { Children = { new KeyValue("category_19", "1"), new KeyValue("category_new", "1") } };
            var app = new AppInfo(steam3, 222, new KeyValue { Children = { new KeyValue("common") { Children = { category } } } });

            Assert.Equal(new[] { Category.Mods }, app.Categories);
        }

        [Theory]
        [InlineData("{\"101\":[1")]
        [InlineData("null")]
        [InlineData("")]
        public void DamagedListOfDownloads_IsEmptyNamedOnceAndReplacedByAGoodOne(string content)
        {
            string directory = Directory.CreateTempSubdirectory("steam-damaged-list-").FullName;
            try
            {
                string path = Path.Combine(directory, "success.json");
                File.WriteAllText(path, content);
                var console = new TestConsole();
                console.Profile.Width = 1000;
                var depots = new List<DepotInfo> { new DepotInfo(new KeyValue("101"), 100) { ManifestId = 1 } };

                var handler = new DepotHandler(null!, null!, null!, path, ansiConsole: console);

                Assert.False(handler.AppIsUpToDate(depots));
                Assert.Single(console.Lines, line => line.Contains(path, StringComparison.Ordinal));
                Assert.True(handler.MarkDownloadAsSuccessful(depots, null, null, "one"));
                Assert.True(new DepotHandler(null!, null!, null!, path).AppIsUpToDate(depots));
            }
            finally { Directory.Delete(directory, true); }
        }

        [Fact]
        public void MissingListOfDownloads_IsEmptyWithoutALogLine()
        {
            string directory = Directory.CreateTempSubdirectory("steam-missing-list-").FullName;
            try
            {
                var console = new TestConsole();
                var depots = new List<DepotInfo> { new DepotInfo(new KeyValue("101"), 100) { ManifestId = 1 } };
                foreach (string path in new[] { Path.Combine(directory, "success.json"), Path.Combine(directory, "missing", "success.json") })
                {
                    Assert.False(new DepotHandler(null!, null!, null!, path, ansiConsole: console).AppIsUpToDate(depots));
                }
                Assert.Empty(console.Output);
            }
            finally { Directory.Delete(directory, true); }
        }

        // The folder is a link to itself, as in SavedLoginOutlivesRefusedReadsTests: every open below it is refused.
        [Fact]
        public void ListOfDownloadsInARefusedFolder_FailsWithTheReason()
        {
            if (System.OperatingSystem.IsWindows()) return;

            string folder = Path.Combine(Path.GetTempPath(), "steam-refused-list-" + Guid.NewGuid().ToString("N"));
            Directory.CreateSymbolicLink(folder, folder);
            try
            {
                var console = new TestConsole();
                console.Profile.Width = 1000;
                var depots = new List<DepotInfo> { new DepotInfo(new KeyValue("101"), 100) { ManifestId = 1 } };
                var handler = new DepotHandler(null!, null!, null!, Path.Combine(folder, "success.json"), ansiConsole: console);

                Assert.False(handler.AppIsUpToDate(depots));
                Assert.False(handler.AppIsUpToDate(depots));
                Assert.Single(console.Lines, line => line.Contains(folder, StringComparison.Ordinal));

                IOException refused = Assert.ThrowsAny<IOException>(() => { handler.MarkDownloadAsSuccessful(depots, null, null, "one"); });
                Assert.False(refused is FileNotFoundException or DirectoryNotFoundException);
                Assert.Contains(folder, refused.Message, StringComparison.Ordinal);
            }
            finally { File.Delete(folder); }
        }

        // Only the list itself is a link here, so a handler that wrote a new list would replace the link.
        [Fact]
        public void UnreadableListOfDownloads_IsAddedToWhatTheManagerSentOnceItCanBeRead()
        {
            if (System.OperatingSystem.IsWindows()) return;

            string directory = Directory.CreateTempSubdirectory("steam-unreadable-list-").FullName;
            try
            {
                string path = Path.Combine(directory, "success.json");
                File.WriteAllText(path + ".moved", "{\"101\":[1],\"102\":[2]}");
                File.CreateSymbolicLink(path, path);
                var handler = new DepotHandler(null!, null!, null!, path);

                handler.SetCachedManifests(new[] { (101U, 5UL), (103U, 3UL) });

                Assert.True(handler.AppIsUpToDate(new List<DepotInfo> { Depot(101, 5), Depot(103, 3) }));
                Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { Depot(102, 2) }));
                Assert.ThrowsAny<IOException>(() => { handler.MarkDownloadAsSuccessful(new List<DepotInfo> { Depot(104, 4) }, null, null, "one"); });
                Assert.NotNull(new FileInfo(path).LinkTarget);

                File.Delete(path);
                File.Move(path + ".moved", path);

                var known = new List<DepotInfo> { Depot(101, 1), Depot(101, 5), Depot(102, 2), Depot(103, 3) };
                Assert.True(handler.AppIsUpToDate(known));
                Assert.True(handler.MarkDownloadAsSuccessful(new List<DepotInfo> { Depot(104, 4) }, null, null, "one"));
                known.Add(Depot(104, 4));
                Assert.True(new DepotHandler(null!, null!, null!, path).AppIsUpToDate(known));
            }
            finally { Directory.Delete(directory, true); }
        }

        [Fact]
        public void ClearOfTheListOfDownloads_CountsTheFileAndNeverHidesAListItCouldNotDelete()
        {
            if (System.OperatingSystem.IsWindows()) return;

            string directory = Directory.CreateTempSubdirectory("steam-cleared-list-").FullName;
            try
            {
                string folder = Path.Combine(directory, "config");
                string path = Path.Combine(folder, "success.json");
                var baselines = new IncrementalBaselineStore(Path.Combine(directory, "incremental"));
                Directory.CreateDirectory(folder);
                File.WriteAllText(path, "{\"101\":[1],\"102\":[2]}");

                Assert.Equal(2, new DepotHandler(null!, null!, null!, path, baselineStore: baselines).ClearCachedManifests());
                Assert.False(File.Exists(path));

                File.WriteAllText(path, "{\"101\":[1]}");
                Directory.Move(folder, folder + ".moved");
                Directory.CreateSymbolicLink(folder, folder);
                var handler = new DepotHandler(null!, null!, null!, path, baselineStore: baselines);
                handler.SetCachedManifests(new[] { (103U, 3UL) });
                Assert.Equal(1, handler.ClearCachedManifests());
                Assert.False(handler.AppIsUpToDate(new List<DepotInfo> { Depot(103, 3) }));
                File.Delete(folder);
                Directory.Move(folder + ".moved", folder);

                Assert.True(handler.MarkDownloadAsSuccessful(new List<DepotInfo> { Depot(104, 4) }, null, null, "one"));
                Assert.True(new DepotHandler(null!, null!, null!, path).AppIsUpToDate(new List<DepotInfo> { Depot(101, 1), Depot(104, 4) }));
            }
            finally { Directory.Delete(directory, true); }
        }

        private static DepotInfo Depot(uint depotId, ulong manifestId) => new(new KeyValue($"{depotId}"), 100) { ManifestId = manifestId };
    }
}
