using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.IncrementalBaselineStoreTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StatusReadPoolAndEstimateTests
{
    private const string Generation = "g1";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(10);

    // Steam lists five cacheable servers.  A version 2 cache check of five outdated apps reaches its deadline while
    // four manifest downloads are still out on an edge that has not answered yet.  A size estimate started before or
    // after the check ends must finish without waiting on the abandoned downloads (answering size-failed when only
    // abandoned status reads hold the remaining servers) and release preparation so a prefill run behind it starts.
    [Fact(Timeout = 60_000)]
    public async Task AnEstimateAfterAnAbandonedCheckOnAFiveServerPool_FinishesAndLetsPrefillStart()
    {
        var problems = new List<string>();
        foreach (var estimateStartsBeforeDeadline in new[] { false, true })
        {
            var problem = await RunAbandonedCheckEstimateOrderAsync(estimateStartsBeforeDeadline);
            if (problem != null)
            {
                problems.Add(problem);
            }
        }

        Assert.True(problems.Count == 0,
            "a cache check given up on while four of five servers still ran abandoned manifest downloads left the "
            + "next size estimate holding preparation and blocking prefill:\n"
            + string.Join("\n", problems));
    }

    // Steam lists five cacheable servers.  While a version 2 cache check holds four servers sizing outdated apps, two
    // concurrent prefill runs must both obtain CDN servers (on both the chunk DownloadHandler path and the manifest +
    // chunk path) rather than throwing CdnExhaustionException on the second run.
    [Fact(Timeout = 60_000)]
    public async Task TwoConcurrentPrefillRunsBesideACacheCheckOnAFiveServerPool_BothGetAServer()
    {
        var problems = new List<string>();
        foreach (var secondTakesManifest in new[] { false, true })
        {
            var problem = await RunSecondPrefillBesideCheckCaseAsync(secondTakesManifest);
            if (problem != null)
            {
                problems.Add(problem);
            }
        }

        Assert.True(problems.Count == 0,
            "a second concurrent prefill run beside a five-wide cache check on a five-server pool failed with "
            + "CdnExhaustionException:\n"
            + string.Join("\n", problems));
    }

    // In one size estimate, an app that gets an answered manifest-code request from Steam proves Steam is answering
    // again, so a later unrelated unanswered manifest-code request must answer that second app as size-failed too,
    // whereas an intermediate app whose manifest was already cached on disk never asked Steam and must not reset the
    // consecutive unanswered count.
    [Fact(Timeout = 60_000)]
    public async Task AnAnsweredSteamSizingResetsUnansweredCount_WhileACachedManifestDoesNot()
    {
        var problems = new List<string>();
        var answeredProblem = await RunOrderedEstimateWithIntermediateAppAsync(intermediateManifestCached: false);
        if (answeredProblem != null)
        {
            problems.Add(answeredProblem);
        }

        var cachedProblem = await RunOrderedEstimateWithIntermediateAppAsync(intermediateManifestCached: true);
        if (cachedProblem != null)
        {
            problems.Add(cachedProblem);
        }

        Assert.True(problems.Count == 0,
            "size-estimate unanswered Steam request tracking did not match whether intermediate apps asked Steam:\n"
            + string.Join("\n", problems));
    }

    // Two get-selected-apps-status commands with different operating systems overlap: the second arrives while the
    // first is still running inside preparation (both before and during per-app depot filtering).  Each estimate must
    // filter depots with its own requested operating systems rather than overwriting shared download arguments.
    [Fact(Timeout = 60_000)]
    public async Task QueuedEstimateWithDifferentOperatingSystems_KeepsRunningEstimatesOperatingSystems()
    {
        var problems = new List<string>();
        foreach (var firstWindowsThenLinux in new[] { true, false })
        {
            foreach (var overlapDuringDepotFiltering in new[] { false, true })
            {
                var problem = await RunOverlappingOperatingSystemEstimatesAsync(firstWindowsThenLinux, overlapDuringDepotFiltering);
                if (problem != null)
                {
                    problems.Add(problem);
                }
            }
        }

        Assert.True(problems.Count == 0,
            "a queued get-selected-apps-status command with different operating systems overwrote the running "
            + "estimate's operating-system filter:\n"
            + string.Join("\n", problems));
    }

    private static async Task<string?> RunAbandonedCheckEstimateOrderAsync(bool estimateStartsBeforeDeadline)
    {
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        var servers = Enumerable.Range(0, 5).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index)).ToArray();
        var checkApps = Enumerable.Range(0, 5).Select(index => (uint)(4100 + index * 10)).ToList();
        const uint estimateApp = 4200;
        const uint prefillApp = 4300;
        var abandonedDownloads = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var estimateCodeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseEstimateCode = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        DepotInfo? estimateDepot = null;
        DepotInfo? prefillDepot = null;

        using var harness = new ManagerHarness(
            clock: clock,
            steamServers: servers,
            manifestCode: async depot =>
            {
                if (estimateDepot != null && depot.DepotId == estimateDepot.DepotId)
                {
                    estimateCodeEntered.TrySetResult();
                    await releaseEstimateCode.Task;
                }
                return 1UL;
            },
            manifestDownload: depot =>
                prefillDepot != null && depot.DepotId == prefillDepot.DepotId
                    ? Task.FromResult(OneChunkManifest())
                    : abandonedDownloads.Task);

        var checkDepots = checkApps.Select(appId =>
        {
            harness.AddOutdatedGame(appId, Generation);
            return new DepotInfo(new KeyValue((appId + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)), appId) { ManifestId = 1 };
        }).ToList();
        estimateDepot = harness.AddGame(estimateApp).Depots[0];
        prefillDepot = harness.AddGame(prefillApp).Depots[0];

        using var estimateStop = new CancellationTokenSource();
        using var prefillStop = new CancellationTokenSource();
        try
        {
            var check = harness.CheckOutdatedAsync(checkApps, clock.GetUtcNow().AddMinutes(5), Generation);
            for (var sent = 0; sent < 4; sent++)
            {
                Assert.True(await harness.ManifestRequests.WaitAsync(Guard),
                    $"check sent only {sent} manifest downloads");
            }

            Task<List<AppStatus>>? estimate = null;
            if (estimateStartsBeforeDeadline)
            {
                estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { estimateApp }, cancellationToken: estimateStop.Token);
                Assert.True(await AnswersInTimeAsync(estimateCodeEntered.Task), "estimate did not start manifest code before deadline");
                releaseEstimateCode.TrySetResult();
            }
            else
            {
                releaseEstimateCode.TrySetResult();
            }

            // Advance past the check's deadline so the check gives up while its 4 manifest downloads remain out,
            // leaving 1 free server in the 5-server pool.
            clock.Advance(TimeSpan.FromMinutes(5));
            await check.WaitAsync(Guard);

            estimate ??= harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { estimateApp }, cancellationToken: estimateStop.Token);
            var prefill = harness.Manager.DownloadMultipleAppsAsync(
                false, false, null, false, prefillStop.Token, appIds: new List<uint> { prefillApp });

            var estimateFinished = await AnswersInTimeAsync(estimate);
            var prefillFinished = estimateFinished && await AnswersInTimeAsync(prefill);
            if (!estimateFinished)
            {
                estimateStop.Cancel();
            }
            if (!prefillFinished)
            {
                prefillStop.Cancel();
            }

            List<AppStatus>? statuses = null;
            var estimateFailure = await Record.ExceptionAsync(async () => statuses = await estimate);
            var prefillFailure = await Record.ExceptionAsync(() => prefill);

            var orderName = estimateStartsBeforeDeadline
                ? "estimate started before check deadline"
                : "estimate started after check deadline";
            if (!estimateFinished)
            {
                return $"{orderName}: estimate waited past {Guard.TotalSeconds:0} s holding preparation while prefill waited behind it";
            }
            if (estimateFailure != null)
            {
                return $"{orderName}: estimate threw {estimateFailure.GetType().Name}: {estimateFailure.Message}";
            }
            var appStatus = Assert.Single(statuses!);
            var reportedSizeFailed = appStatus.UnavailableReasonCode == "size-failed"
                && appStatus.UnavailableReason == "Failed to calculate size";
            if (!reportedSizeFailed)
            {
                return $"{orderName}: estimate answered code '{appStatus.UnavailableReasonCode}' ('{appStatus.UnavailableReason}', size {appStatus.DownloadSize}) instead of 'size-failed' ('Failed to calculate size')";
            }
            if (!prefillFinished || prefillFailure != null)
            {
                return $"{orderName}: prefill behind the estimate "
                    + (!prefillFinished ? $"waited past {Guard.TotalSeconds:0} s" : $"threw {prefillFailure!.GetType().Name}: {prefillFailure.Message}");
            }
            return null;
        }
        finally
        {
            releaseEstimateCode.TrySetResult();
            abandonedDownloads.TrySetResult(OneChunkManifest());
            File.Delete(estimateDepot.ManifestFileName);
            File.Delete(prefillDepot.ManifestFileName);
            foreach (var depot in checkDepots)
            {
                var files = Directory.GetFiles(Settings.AppConfig.TempDir, $"{depot.SourceAppId}_{depot.SourceAppId}_{depot.DepotId}_*.bin");
                foreach (var file in files)
                {
                    File.Delete(file);
                }
            }
        }
    }

    private static async Task<string?> RunSecondPrefillBesideCheckCaseAsync(bool secondTakesManifest)
    {
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        var servers = Enumerable.Range(0, 5).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index)).ToArray();
        var checkApps = Enumerable.Range(0, 5).Select(index => (uint)(4100 + index * 10)).ToList();
        const uint secondPrefillApp = 4902;
        var checkManifestDownload = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstRunHold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstRunEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondEnteredCode = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondCode = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        DepotInfo? secondDepot = null;

        using var harness = new ManagerHarness(
            clock: clock,
            steamServers: servers,
            manifestDownload: depot =>
                secondDepot != null && depot.DepotId == secondDepot.DepotId
                    ? Task.FromResult(OneChunkManifest())
                    : checkManifestDownload.Task);

        foreach (var appId in checkApps)
        {
            harness.AddOutdatedGame(appId, Generation);
        }
        secondDepot = harness.AddGame(secondPrefillApp).Depots[0];

        using var budget = new RequestBudget(16);
        var claims = new ItemClaims();
        using var checkStop = new CancellationTokenSource();
        using var secondStop = new CancellationTokenSource();
        using var firstHandler = new DownloadHandler(new TestConsole(), harness.Pool, new CdnAuthorizationTests.CallbackHandler(async (_, ct) =>
        {
            firstRunEntered.TrySetResult();
            await firstRunHold.Task.WaitAsync(ct);
            return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) };
        }), "cache.invalid");
        using var secondHandler = new DownloadHandler(new TestConsole(), harness.Pool, harness.Chunks, "cache.invalid");
        var manifestHandler = new ManifestHandler(
            new TestConsole(),
            harness.Pool,
            async depot =>
            {
                if (secondTakesManifest && depot.DepotId == secondDepot.DepotId)
                {
                    secondEnteredCode.TrySetResult();
                    await releaseSecondCode.Task;
                }
                return 1UL;
            },
            (_, _, _) => Task.FromResult(OneChunkManifest()));

        try
        {
            var check = harness.CheckOutdatedAsync(checkApps, clock.GetUtcNow().AddMinutes(5), Generation, checkStop.Token);
            for (var sent = 0; sent < 4; sent++)
            {
                Assert.True(await harness.ManifestRequests.WaitAsync(Guard),
                    $"check sent only {sent} manifest downloads");
            }

            // Run A takes the 5th (last free) server in DownloadHandler.
            var firstRun = Task.Run(async () =>
            {
                var options = new RunOptions { AppIds = new[] { "4901" }, MaxConcurrency = 1 };
                var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, claims);
                PrefillRun.Current.Value = run;
                return await firstHandler.DownloadQueuedChunksAsync(
                    new List<QueuedRequest> { default }, run.Arguments, appId: 4901);
            });
            Assert.True(await AnswersInTimeAsync(firstRunEntered.Task), "first prefill run did not start its chunk request");

            var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var secondRun = Task.Run(async () =>
            {
                var options = new RunOptions { AppIds = new[] { secondPrefillApp.ToString(System.Globalization.CultureInfo.InvariantCulture) }, MaxConcurrency = 1 };
                var progress = new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options);
                var run = new PrefillRun(options, progress, budget, claims);
                PrefillRun.Current.Value = run;
                secondStarted.TrySetResult();
                if (secondTakesManifest)
                {
                    var (manifests, skipped) = await manifestHandler.GetAllManifestsAsync(
                        new List<DepotInfo> { new(secondDepot) }, secondStop.Token);
                    if (skipped.Count > 0 || manifests.Count != 1)
                    {
                        return false;
                    }
                }
                return await secondHandler.DownloadQueuedChunksAsync(
                    new List<QueuedRequest> { default }, run.Arguments, appId: secondPrefillApp, cancellationToken: secondStop.Token);
            });

            if (secondTakesManifest)
            {
                Assert.True(await AnswersInTimeAsync(secondEnteredCode.Task), "second prefill run did not enter manifest code");
                releaseSecondCode.TrySetResult();
            }
            else
            {
                Assert.True(await AnswersInTimeAsync(secondStarted.Task), "second prefill run did not start");
            }

            // Hold all 5 servers past ManifestHandler's 3 retry delays (0.5 s + 1.0 s = 1.5 s) so a synchronous
            // TakeConnection throws on all 3 attempts instead of waiting on the status-read turn, then let the
            // check's manifest downloads finish so a waiting prefill run receives a returned server.
            var prematureCompletion = await Task.WhenAny(secondRun, Task.Delay(TimeSpan.FromMilliseconds(1800)));
            _ = prematureCompletion;
            checkManifestDownload.TrySetResult(OneChunkManifest());
            firstRunHold.TrySetResult();

            bool? secondSucceeded = null;
            var secondFailure = await Record.ExceptionAsync(async () => secondSucceeded = await secondRun.WaitAsync(Guard));
            await firstRun.WaitAsync(Guard);
            await Record.ExceptionAsync(() => check.WaitAsync(Guard));

            var pathName = secondTakesManifest ? "prefill ManifestHandler + DownloadHandler path" : "prefill chunk DownloadHandler path";
            if (secondFailure != null)
            {
                return $"{pathName}: second concurrent prefill run threw {secondFailure.GetType().Name}: {secondFailure.Message}";
            }
            if (secondSucceeded != true)
            {
                return $"{pathName}: second concurrent prefill run skipped its manifest or failed instead of waiting for a server";
            }
            return null;
        }
        finally
        {
            checkStop.Cancel();
            secondStop.Cancel();
            releaseSecondCode.TrySetResult();
            checkManifestDownload.TrySetResult(OneChunkManifest());
            firstRunHold.TrySetResult();
            File.Delete(secondDepot.ManifestFileName);
            foreach (var appId in checkApps)
            {
                var files = Directory.GetFiles(Settings.AppConfig.TempDir, $"{appId}_{appId}_{appId + 1}_*.bin");
                foreach (var file in files)
                {
                    File.Delete(file);
                }
            }
        }
    }

    // The estimate's mark for an unanswered Steam sizing request.  It is a local of the running estimate, captured by
    // its per-app loop, so it is found by its declared name on the scopes the estimate's state machine holds.
    private static int UnansweredSizing(Task estimate)
    {
        var stateMachine = estimate.GetType().GetField("StateMachine")?.GetValue(estimate);
        foreach (var field in stateMachine?.GetType().GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic) ?? [])
        {
            var scope = field.GetValue(stateMachine);
            var mark = scope?.GetType().GetField("unansweredSizing");
            if (mark != null)
            {
                return (int)mark.GetValue(scope)!;
            }
        }
        throw new Xunit.Sdk.XunitException("estimate state not found");
    }

    private static async Task<string?> RunOrderedEstimateWithIntermediateAppAsync(bool intermediateManifestCached)
    {
        const uint firstAppId = 4100;
        const uint middleAppId = 4110;
        const uint thirdAppId = 4120;
        var unanswered = new CancellationToken(canceled: true);
        var firstEnteredCode = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var middleEnteredLink = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thirdEnteredLink = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var middleSized = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var linkGateMiddle = new TaskCompletionSource<AppInfo>(TaskCreationOptions.RunContinuationsAsynchronously);
        var linkGateThird = new TaskCompletionSource<AppInfo>(TaskCreationOptions.RunContinuationsAsynchronously);
        DepotInfo? firstDepot = null;
        DepotInfo? middleDepot = null;
        DepotInfo? thirdDepot = null;

        using var harness = new ManagerHarness(
            manifestCode: async depot =>
            {
                if (depot.DepotId == firstDepot!.DepotId)
                {
                    firstEnteredCode.TrySetResult();
                    return await Task.FromCanceled<ulong>(unanswered);
                }
                if (depot.DepotId == middleDepot!.DepotId)
                {
                    return 1UL;
                }
                await middleSized.Task;
                return await Task.FromCanceled<ulong>(unanswered);
            },
            manifestDownload: depot =>
            {
                var manifest = OneChunkManifest();
                if (depot.DepotId == middleDepot!.DepotId)
                {
                    middleSized.TrySetResult();
                }
                return Task.FromResult(manifest);
            });

        var app1 = harness.AddGame(firstAppId);
        var app2 = harness.AddGame(middleAppId);
        var app3 = harness.AddGame(thirdAppId);
        firstDepot = app1.Depots[0];
        middleDepot = app2.Depots[0];
        thirdDepot = app3.Depots[0];

        const uint middleLinkAppId = 5110;
        const uint thirdLinkAppId = 5120;
        var middleLinkApp = harness.AddGame(middleLinkAppId);
        middleLinkApp.Depots.Clear();
        middleLinkApp.Depots.Add(new DepotInfo(new KeyValue(middleDepot.DepotId.ToString(System.Globalization.CultureInfo.InvariantCulture)), middleLinkAppId)
        {
            ManifestId = middleDepot.ManifestId
        });
        var thirdLinkApp = harness.AddGame(thirdLinkAppId);
        thirdLinkApp.Depots.Clear();
        thirdLinkApp.Depots.Add(new DepotInfo(new KeyValue(thirdDepot.DepotId.ToString(System.Globalization.CultureInfo.InvariantCulture)), thirdLinkAppId)
        {
            ManifestId = thirdDepot.ManifestId
        });

        app2.Depots.Clear();
        var middleLinkedRoot = new KeyValue(middleDepot.DepotId.ToString(System.Globalization.CultureInfo.InvariantCulture))
        {
            Children = { new KeyValue("depotfromapp", middleLinkAppId.ToString(System.Globalization.CultureInfo.InvariantCulture)) }
        };
        var middleLinkedDepot = new DepotInfo(middleLinkedRoot, middleAppId);
        app2.Depots.Add(middleLinkedDepot);

        app3.Depots.Clear();
        var thirdLinkedRoot = new KeyValue(thirdDepot.DepotId.ToString(System.Globalization.CultureInfo.InvariantCulture))
        {
            Children = { new KeyValue("depotfromapp", thirdLinkAppId.ToString(System.Globalization.CultureInfo.InvariantCulture)) }
        };
        var thirdLinkedDepot = new DepotInfo(thirdLinkedRoot, thirdAppId);
        app3.Depots.Add(thirdLinkedDepot);

        var cachedPath = new DepotInfo(middleLinkedDepot) { ManifestId = middleDepot.ManifestId }.ManifestFileName;
        var uncachedFirstPath = firstDepot.ManifestFileName;
        var uncachedThirdPath = new DepotInfo(thirdLinkedDepot) { ManifestId = thirdDepot.ManifestId }.ManifestFileName;
        if (intermediateManifestCached)
        {
            CreateManifest(middleDepot.DepotId, middleDepot.ManifestId!.Value, ("0123456789abcdef0123456789abcdef01234567", 5))
                .SaveToFile(cachedPath);
            middleSized.TrySetResult();
        }

        Moq.Mock.Get(harness.Catalog)
            .Setup(catalog => catalog.GetAppInfoAsync(middleLinkAppId, Moq.It.IsAny<CancellationToken>()))
            .Returns(() =>
            {
                middleEnteredLink.TrySetResult();
                return linkGateMiddle.Task;
            });
        Moq.Mock.Get(harness.Catalog)
            .Setup(catalog => catalog.GetAppInfoAsync(thirdLinkAppId, Moq.It.IsAny<CancellationToken>()))
            .Returns(() =>
            {
                thirdEnteredLink.TrySetResult();
                return linkGateThird.Task;
            });

        try
        {
            var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { firstAppId, middleAppId, thirdAppId });
            Assert.True(await AnswersInTimeAsync(firstEnteredCode.Task), "first app did not reach manifest code");
            Assert.True(await AnswersInTimeAsync(middleEnteredLink.Task), "middle app did not reach link gate");
            Assert.True(await AnswersInTimeAsync(thirdEnteredLink.Task), "third app did not reach link gate");

            // Wait until firstApp's manifest phase has finished (so its catch block runs) before releasing middleApp.
            var manifestPhasesField = DaemonReliabilityTests.PrivateField(harness.Manager, "_manifestPhases");
            using (var phaseWait = new CancellationTokenSource(Guard))
            {
                while ((int)manifestPhasesField.GetValue(harness.Manager)! > 0)
                {
                    await Task.Delay(5, phaseWait.Token);
                }
            }

            linkGateMiddle.TrySetResult(middleLinkApp);
            Assert.True(await AnswersInTimeAsync(middleSized.Task), "middle app did not finish manifest read");
            using (var phaseWait = new CancellationTokenSource(Guard))
            {
                while ((int)manifestPhasesField.GetValue(harness.Manager)! > 0)
                {
                    await Task.Delay(5, phaseWait.Token);
                }
                // The middle app clears the unanswered mark on the line after its manifest phase ends, so the
                // phase count alone does not show that it has.
                while (!intermediateManifestCached && UnansweredSizing(estimate) != 0)
                {
                    await Task.Delay(5, phaseWait.Token);
                }
            }

            linkGateThird.TrySetResult(thirdLinkApp);

            List<AppStatus>? statuses = null;
            var failure = await Record.ExceptionAsync(async () => statuses = await estimate.WaitAsync(Guard));

            if (!intermediateManifestCached)
            {
                if (failure != null)
                {
                    return $"app1 unanswered, app2 answered from Steam, app3 unanswered: estimate threw {failure.GetType().Name}: {failure.Message} instead of sizing app2 and reporting app1/app3 size-failed";
                }
                var byId = statuses!.ToDictionary(s => s.AppId);
                if (byId[firstAppId].UnavailableReasonCode != "size-failed"
                    || byId[middleAppId].UnavailableReasonCode != null
                    || byId[middleAppId].DownloadSize != 3
                    || byId[thirdAppId].UnavailableReasonCode != "size-failed")
                {
                    return $"app1 unanswered, app2 answered from Steam, app3 unanswered: got "
                        + string.Join(", ", statuses!.Select(s => $"{s.AppId}:{s.UnavailableReasonCode ?? s.DownloadSize.ToString(System.Globalization.CultureInfo.InvariantCulture)}"));
                }
                return null;
            }

            if (failure is not SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable })
            {
                return $"app1 unanswered, app2 already cached on disk (never asked Steam), app3 unanswered: "
                    + (failure == null
                        ? "estimate returned statuses instead of ending as SteamConnectionException"
                        : $"estimate threw {failure.GetType().Name} instead of SteamConnectionException");
            }
            return null;
        }
        finally
        {
            linkGateMiddle.TrySetResult(middleLinkApp);
            linkGateThird.TrySetResult(thirdLinkApp);
            middleSized.TrySetResult();
            File.Delete(cachedPath);
            File.Delete(uncachedFirstPath);
            File.Delete(uncachedThirdPath);
        }
    }

    private static async Task<string?> RunOverlappingOperatingSystemEstimatesAsync(bool firstWindowsThenLinux, bool overlapDuringDepotFiltering)
    {
        const uint firstTargetAppId = 4100;
        const uint secondTargetAppId = 4110;
        const uint linkAppId = 5100;
        var firstOs = firstWindowsThenLinux ? "windows" : "linux";
        var secondOs = firstWindowsThenLinux ? "linux" : "windows";
        var firstExpectedSize = firstWindowsThenLinux ? 3L : 7L;
        var secondExpectedSize = firstWindowsThenLinux ? 7L : 3L;

        var firstReachedHold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstHold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var harness = new ManagerHarness();
        var game1 = harness.AddGame(firstTargetAppId);
        var game2 = harness.AddGame(secondTargetAppId);
        var linkApp = harness.AddGame(linkAppId);
        linkApp.Depots.Clear();
        linkApp.Depots.Add(new DepotInfo(new KeyValue("4101"), linkAppId) { ManifestId = 10 });
        linkApp.Depots.Add(new DepotInfo(new KeyValue("4102"), linkAppId) { ManifestId = 20 });

        void ConfigureTwoOsDepots(AppInfo game, uint appId, bool useLinkForHold)
        {
            game.Depots.Clear();
            var winKey = new KeyValue("4101")
            {
                Children = { new KeyValue("config") { Children = { new KeyValue("oslist", "windows") } } }
            };
            var linuxKey = new KeyValue("4102")
            {
                Children = { new KeyValue("config") { Children = { new KeyValue("oslist", "linux") } } }
            };
            if (useLinkForHold)
            {
                winKey.Children.Add(new KeyValue("depotfromapp", linkAppId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                linuxKey.Children.Add(new KeyValue("depotfromapp", linkAppId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                game.Depots.Add(new DepotInfo(winKey, appId));
                game.Depots.Add(new DepotInfo(linuxKey, appId));
            }
            else
            {
                game.Depots.Add(new DepotInfo(winKey, appId) { ManifestId = 10 });
                game.Depots.Add(new DepotInfo(linuxKey, appId) { ManifestId = 20 });
            }
        }

        ConfigureTwoOsDepots(game1, firstTargetAppId, useLinkForHold: overlapDuringDepotFiltering);
        ConfigureTwoOsDepots(game2, secondTargetAppId, useLinkForHold: false);
        harness.Session.LicenseManager._userLicenses.OwnedDepotIds.Add(4101);
        harness.Session.LicenseManager._userLicenses.OwnedDepotIds.Add(4102);

        var savedPaths = new List<string>();
        foreach (var sourceAppId in new[] { firstTargetAppId, secondTargetAppId })
        {
            foreach (var requestAppId in new[] { sourceAppId, linkAppId })
            {
                var winPath = $"{Settings.AppConfig.TempDir}/{sourceAppId}_{requestAppId}_4101_10.bin";
                var linuxPath = $"{Settings.AppConfig.TempDir}/{sourceAppId}_{requestAppId}_4102_20.bin";
                CreateManifest(4101, 10, ("0123456789abcdef0123456789abcdef01234567", 3)).SaveToFile(winPath);
                CreateManifest(4102, 20, ("fedcba9876543210fedcba9876543210fedcba98", 7)).SaveToFile(linuxPath);
                savedPaths.Add(winPath);
                savedPaths.Add(linuxPath);
            }
        }

        if (!overlapDuringDepotFiltering)
        {
            var appDetailsCall = 0;
            Moq.Mock.Get(harness.Catalog)
                .Setup(catalog => catalog.RetrieveAppMetadataAsync(
                    Moq.It.IsAny<List<uint>>(), Moq.It.IsAny<bool>(), Moq.It.IsAny<CancellationToken>()))
                .Returns(async () =>
                {
                    if (Interlocked.Increment(ref appDetailsCall) == 1)
                    {
                        firstReachedHold.TrySetResult();
                        await releaseFirstHold.Task;
                    }
                });
        }
        else
        {
            var linkCalls = 0;
            Moq.Mock.Get(harness.Catalog)
                .Setup(catalog => catalog.GetAppInfoAsync(linkAppId, Moq.It.IsAny<CancellationToken>()))
                .Returns(async () =>
                {
                    if (Interlocked.Increment(ref linkCalls) == 1)
                    {
                        firstReachedHold.TrySetResult();
                        await releaseFirstHold.Task;
                    }
                    return linkApp;
                });
        }

        try
        {
            var selected = overlapDuringDepotFiltering
                ? $"[{firstTargetAppId},{secondTargetAppId}]"
                : $"[{firstTargetAppId}]";
            var selectResponse = await InvokeAsync(harness.Commands, new CommandRequest
            {
                Id = "select-1",
                Type = "set-selected-apps",
                Parameters = new Dictionary<string, string> { ["appIds"] = selected }
            });
            Assert.True(selectResponse.Success, selectResponse.Error);

            var preparation = (SemaphoreSlim)DaemonReliabilityTests.PrivateField(harness.Manager, "_preparation").GetValue(harness.Manager)!;
            var firstEstimate = InvokeAsync(harness.Commands, new CommandRequest
            {
                Id = "est-1",
                Type = "get-selected-apps-status",
                Parameters = new Dictionary<string, string> { ["os"] = firstOs }
            });

            Assert.True(await AnswersInTimeAsync(firstReachedHold.Task), "first estimate did not reach hold gate");

            var secondEstimate = InvokeAsync(harness.Commands, new CommandRequest
            {
                Id = "est-2",
                Type = "get-selected-apps-status",
                Parameters = new Dictionary<string, string> { ["os"] = secondOs }
            });

            // Wait deterministically until the second estimate is queued on _preparation.
            using (var waitTimeout = new CancellationTokenSource(Guard))
            {
                while (preparation.CurrentCount != 0 || secondEstimate.IsCompleted)
                {
                    await Task.Delay(5, waitTimeout.Token);
                }
                await Task.Delay(25, waitTimeout.Token);
            }

            releaseFirstHold.TrySetResult();

            var firstResponse = await firstEstimate.WaitAsync(Guard);
            var secondResponse = await secondEstimate.WaitAsync(Guard);

            Assert.True(firstResponse.Success, firstResponse.Error);
            Assert.True(secondResponse.Success, secondResponse.Error);

            var firstApps = Assert.IsType<SelectedAppsStatus>(firstResponse.Data).Apps;
            var secondApps = Assert.IsType<SelectedAppsStatus>(secondResponse.Data).Apps;

            var stageName = overlapDuringDepotFiltering ? "queued while first resolved linked depot" : "queued while first loaded metadata";
            if (firstApps.Any(app => app.DownloadSize != firstExpectedSize)
                || secondApps.Any(app => app.DownloadSize != secondExpectedSize))
            {
                return $"{stageName} ({firstOs} then {secondOs}): first estimate sizes [{string.Join(", ", firstApps.Select(a => a.DownloadSize))} B] (expected {firstExpectedSize} B), "
                    + $"second estimate sizes [{string.Join(", ", secondApps.Select(a => a.DownloadSize))} B] (expected {secondExpectedSize} B)";
            }
            return null;
        }
        finally
        {
            releaseFirstHold.TrySetResult();
            foreach (var path in savedPaths)
            {
                File.Delete(path);
            }
            File.Delete(Settings.AppConfig.UserSelectedAppsPath);
        }
    }

    private static async Task<bool> AnswersInTimeAsync(Task task) => await Task.WhenAny(task, Task.Delay(Guard)) == task;
}
