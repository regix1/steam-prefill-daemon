using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Text.Json;
using LancachePrefill.Common;
using Moq;
using Spectre.Console;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class ConcurrentPrefillTests
{
    [Fact]
    public async Task ThreeRuns_ReadBodiesTogetherAndCancelOnlyTheTarget()
    {
        var previousLimit = Environment.GetEnvironmentVariable("PREFILL_MAX_RUNS");
        Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", "3");
        var directory = Path.Combine(Path.GetTempPath(), "steam-runs-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var entered = Enumerable.Range(0, 3).Select(_ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var disposed = new int[3];
        var sent = new int[3];
        var apps = new Dictionary<uint, AppInfo>();
        var manifests = new List<string>();
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        using var commands = new SocketCommandInterface(0);
        try
        {
            for (uint index = 0; index < 3; index++)
            {
                var id = 2000 + index;
                var app = new AppInfo(session, id, new KeyValue { Children = { new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "Game " + id) } } } });
                var depot = new DepotInfo(new KeyValue(id.ToString()), id) { ManifestId = (ulong)Random.Shared.NextInt64(1, long.MaxValue) };
                app.Depots.Add(depot);
                apps.Add(id, app);
                session.LicenseManager._userLicenses.OwnedAppIds.Add(id);
                session.LicenseManager._userLicenses.OwnedDepotIds.Add(id);
                var manifest = (Manifest)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(Manifest));
                typeof(Manifest).GetProperty(nameof(Manifest.Files))!.SetValue(manifest, new List<FileData> { new(new DepotManifest.FileData { Chunks = new List<DepotManifest.ChunkData> { new() { ChunkID = new byte[20], CompressedLength = 3 } } }) });
                typeof(Manifest).GetProperty(nameof(Manifest.DepotId))!.SetValue(manifest, id);
                typeof(Manifest).GetProperty(nameof(Manifest.Id))!.SetValue(manifest, depot.ManifestId.Value);
                manifest.SaveToFile(depot.ManifestFileName);
                manifests.Add(depot.ManifestFileName);
            }
            var console = new ApiConsoleAdapter(new StaticAuthProvider("test", "test"), NullProgress.Instance);
            var sharedApp = new AppInfo(session, 3000, new KeyValue { Children = { new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "Shared game") } } } });
            sharedApp.Depots.Add(new DepotInfo(apps[2000].Depots[0]));
            apps.Add(3000, sharedApp);
            session.LicenseManager._userLicenses.OwnedAppIds.Add(3000);
            var catalog = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
            catalog.Setup(handler => handler.RetrieveAppMetadataAsync(It.IsAny<List<uint>>(), It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
            catalog.Setup(handler => handler.GetAvailableGamesByIdAsync(It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
                .Returns((List<uint> ids, CancellationToken _) => Task.FromResult(ids.Select(id => apps[id]).ToList()));
            catalog.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                .Returns((uint id, CancellationToken _) => Task.FromResult(apps[id]));
            var servers = Enumerable.Range(0, 8).Select(index =>
            {
                var server = new Server();
                typeof(Server).GetProperty(nameof(Server.Host))!.SetValue(server, "cdn-" + index);
                return server;
            });
            var pool = new CdnPool(console, new ConcurrentStack<Server>(servers));
            var depotHandler = new DepotHandler(session, catalog.Object, new ManifestHandler(console, pool, session), Path.Combine(directory, "success.json"));
            var manager = new SteamManager(console, new DownloadArguments(), session, cdnPool: pool, appInfoHandler: catalog.Object,
                depotHandler: depotHandler, download: sink => new DownloadHandler(console, pool, new BodyHandler(entered, release, disposed, sent), "cache.invalid", sink));
            typeof(SteamPrefillApi).GetField("_steamManager", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, manager);
            typeof(SteamPrefillApi).GetField("_isInitialized", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, true);
            typeof(SocketCommandInterface).GetField("_api", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(commands, api);
            var status = Assert.IsType<StatusData>((await InvokeAsync(commands, new CommandRequest { Type = "status" })).Data);
            Assert.Equal(3, status.MaxConcurrentRuns);
            var ids = Enumerable.Range(0, 3).Select(_ => Guid.NewGuid().ToString("D")).ToArray();
            var starts = ids.Select((id, index) => new CommandRequest
            {
                Id = id,
                Type = "prefill",
                Parameters = new()
                {
                    ["protocolVersion"] = "2",
                    ["daemonInstanceId"] = status.DaemonInstanceId!,
                    ["appIds"] = "[" + (2000 + index) + "]",
                    ["force"] = "true",
                    ["maxConcurrency"] = "1"
                }
            }).ToArray();
            var owner = (OwnedOperationCoordinator)typeof(SocketCommandInterface).GetField("_prefillOperation", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(commands)!;
            var firstStart = await InvokeAsync(commands, starts[0]);
            Assert.True(firstStart.Success);
            Assert.Equal("running", Assert.IsType<PrefillStart>(firstStart.Data).State);
            var changed = new CommandRequest { Id = ids[0], Type = "prefill", Parameters = new(starts[0].Parameters!) };
            changed.Parameters["force"] = "false";
            Assert.Equal("operation-conflict", (await InvokeAsync(commands, changed)).ErrorCode);
            var empty = new CommandRequest { Id = Guid.NewGuid().ToString("D"), Type = "prefill", Parameters = new(starts[0].Parameters!) };
            empty.Parameters["appIds"] = "[]";
            Assert.False((await InvokeAsync(commands, empty)).Success);
            await entered[0].Task.WaitAsync(TimeSpan.FromSeconds(5));
            foreach (var appId in new[] { 2000, 3000 })
            {
                var duplicate = new CommandRequest { Id = Guid.NewGuid().ToString("D"), Type = "prefill", Parameters = new(starts[0].Parameters!) };
                duplicate.Parameters["appIds"] = "[" + appId + "]";
                Assert.True((await InvokeAsync(commands, duplicate)).Success);
                await WaitUntilAsync(() => owner.GetActiveOperations().All(run => run.OperationId != duplicate.Id));
                Assert.Equal("skippedOverlap", owner.GetOperation(duplicate.Id)!.Reason);
                Assert.Equal(1, sent[0]);
            }
            foreach (var start in starts.Skip(1))
            {
                var reply = await InvokeAsync(commands, start);
                Assert.True(reply.Success);
                Assert.Equal("running", Assert.IsType<PrefillStart>(reply.Data).State);
            }
            await Task.WhenAll(entered.Select(signal => signal.Task)).WaitAsync(TimeSpan.FromSeconds(5));
            starts[1].Parameters!["appIds"] = "[999]";
            starts[1].Parameters!["force"] = "false";
            starts[1].Parameters!["maxConcurrency"] = "16";
            var excess = await InvokeAsync(commands, new CommandRequest { Id = Guid.NewGuid().ToString("D"), Type = "prefill", Parameters = new(starts[0].Parameters!) });
            Assert.Equal("run-limit", excess.ErrorCode);
            Assert.True((await InvokeAsync(commands, starts[0])).Success);
            Assert.Contains("changeConcurrency", status.Features);
            Assert.Contains("addressProbe", status.Features);
            Assert.Equal(DaemonCommandLane.Control, SocketCommandInterface.ClassifyCommand("change-concurrency"));
            var budget = (RequestBudget)typeof(SocketCommandInterface).GetField("_budget", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(commands)!;
            var raised = await InvokeAsync(commands, new CommandRequest { Type = "change-concurrency", Parameters = new() { ["operationId"] = ids[1], ["daemonInstanceId"] = status.DaemonInstanceId!, ["maxConcurrency"] = "2" } });
            Assert.True(raised.Success);
            Assert.Equal(ids[1], Assert.IsType<RunSnapshot>(raised.Data).OperationId);
            Assert.Equal(2, budget.LimitFor(ids[1]));
            var changeUnknown = await InvokeAsync(commands, new CommandRequest { Type = "change-concurrency", Parameters = new() { ["operationId"] = "unknown", ["daemonInstanceId"] = status.DaemonInstanceId!, ["maxConcurrency"] = "2" } });
            Assert.Equal("operation-not-found", changeUnknown.ErrorCode);
            var changeWrongInstance = await InvokeAsync(commands, new CommandRequest { Type = "change-concurrency", Parameters = new() { ["operationId"] = ids[1], ["daemonInstanceId"] = "previous-instance", ["maxConcurrency"] = "2" } });
            Assert.Equal("instance-changed", changeWrongInstance.ErrorCode);
            var changeToZero = await InvokeAsync(commands, new CommandRequest { Type = "change-concurrency", Parameters = new() { ["operationId"] = ids[1], ["daemonInstanceId"] = status.DaemonInstanceId!, ["maxConcurrency"] = "0" } });
            Assert.False(changeToZero.Success);
            Assert.Equal(2, budget.LimitFor(ids[1]));
            var withoutOperation = await InvokeAsync(commands, new CommandRequest { Type = "cancel-prefill" });
            Assert.Equal("operation-not-found", withoutOperation.ErrorCode);
            var wrongInstance = await InvokeAsync(commands, new CommandRequest { Type = "cancel-prefill", Parameters = new() { ["operationId"] = ids[1], ["daemonInstanceId"] = "previous-instance" } });
            Assert.Equal("instance-changed", wrongInstance.ErrorCode);
            var unknown = await InvokeAsync(commands, new CommandRequest { Type = "cancel-prefill", Parameters = new() { ["operationId"] = "unknown", ["daemonInstanceId"] = status.DaemonInstanceId! } });
            Assert.Equal("operation-not-found", unknown.ErrorCode);
            var cancel = await InvokeAsync(commands, new CommandRequest { Type = "cancel-prefill", Parameters = new() { ["operationId"] = ids[0], ["daemonInstanceId"] = status.DaemonInstanceId! } });
            Assert.Equal("canceling", Assert.IsType<RunSnapshot>(cancel.Data).State);
            await WaitUntilAsync(() => owner.GetActiveOperations().All(run => run.OperationId != ids[0]));
            Assert.Equal(1, owner.GetOperation(ids[0])!.BytesTransferred);
            var repeated = await InvokeAsync(commands, new CommandRequest { Type = "cancel-prefill", Parameters = new() { ["operationId"] = ids[0], ["daemonInstanceId"] = status.DaemonInstanceId! } });
            Assert.Equal("canceled", Assert.IsType<RunSnapshot>(repeated.Data).State);
            Assert.Equal(1, disposed[0]);
            Assert.Equal(0, disposed[1]);
            Assert.Equal(0, disposed[2]);
            release.TrySetResult();
            await WaitUntilAsync(() => owner.GetActiveOperations().Count == 0);
            Assert.Equal("canceled", owner.GetOperation(ids[0])!.State);
            foreach (var id in ids.Skip(1))
            {
                var page = Assert.IsType<PrefillPage>((await InvokeAsync(commands, new CommandRequest { Type = "get-operation", Parameters = new() { ["operationId"] = id, ["daemonInstanceId"] = status.DaemonInstanceId! } })).Data);
                Assert.Equal("completed", page.Operation.State);
                Assert.Equal(3, page.Operation.BytesTransferred);
                Assert.True(page.Options.Force);
                Assert.Equal(1, page.Options.MaxConcurrency);
                Assert.Equal("completed", Assert.Single(page.Items).Result);
                Assert.Single(page.Items[0].Depots!);
            }

            // Removing cached content must override this persistent daemon's successful history.
            var refill = new CommandRequest
            {
                Id = Guid.NewGuid().ToString("D"),
                Type = "prefill",
                Parameters = new(starts[2].Parameters!)
                {
                    ["force"] = "false",
                    ["cachedDepots"] = "[]"
                }
            };
            Assert.True((await InvokeAsync(commands, refill)).Success);
            await owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(2, sent[2]);
            Assert.Equal(3, owner.GetOperation(refill.Id)!.BytesTransferred);
            Assert.Equal(1, owner.GetOperation(refill.Id)!.CompletedApps);

            var cached = new CommandRequest
            {
                Id = Guid.NewGuid().ToString("D"),
                Type = "prefill",
                Parameters = new(refill.Parameters!)
                {
                    ["cachedDepots"] = "[{\"depotId\":2002,\"manifestId\":\"" + apps[2002].Depots[0].ManifestId + "\"}]"
                }
            };
            Assert.True((await InvokeAsync(commands, cached)).Success);
            await owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(2, sent[2]);
            Assert.Equal(0, owner.GetOperation(cached.Id)!.BytesTransferred);
            Assert.Equal(1, owner.GetOperation(cached.Id)!.CachedApps);
        }
        finally
        {
            release.TrySetResult();
            await commands.StopAsync();
            Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", previousLimit);
            foreach (var path in manifests) File.Delete(path);
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task AccountQueueRetainsTimedOutJobAndKeepsPumpLive()
    {
        using var session = new Steam3Session(new TestConsole());
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = session.RequestAsync(() => { entered.TrySetResult(); return release.Task; });
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await Assert.ThrowsAsync<TimeoutException>(() => first.WaitAsync(TimeSpan.Zero));
        using var cancellation = new CancellationTokenSource();
        var canceled = session.RequestAsync(() => Task.FromResult(-1), cancellation.Token);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        var secondEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var second = session.RequestAsync(() => { secondEntered.TrySetResult(); return Task.FromResult(2); });
        Assert.False(secondEntered.Task.IsCompleted);
        var client = (SteamClient)typeof(Steam3Session).GetField("_steamClient", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var callback = (SteamUser.LoggedOffCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOffCallback));
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(callback, new JobID(0));
        var consumed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        session.AuthenticationLost += _ => consumed.TrySetResult();
        client.PostCallback(callback);
        await consumed.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(secondEntered.Task.IsCompleted);
        release.TrySetResult(1);
        Assert.Equal(1, await first);
        Assert.Equal(2, await second.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Theory]
    [InlineData("preparing")]
    [InlineData("downloading")]
    [InlineData("canceling")]
    [InlineData("completed")]
    [InlineData("failed")]
    [InlineData("canceled")]
    public void EveryProgressStatePreservesRootIdentity(string state)
    {
        var snapshot = new RunSnapshot
        {
            OperationId = "run-1",
            DaemonInstanceId = "instance-1",
            Sequence = 7,
            StartedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
            State = state
        };
        var update = SocketCommandInterface.ToProgress(snapshot);
        using var document = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(update, DaemonSerializationContext.Default.PrefillProgressUpdate));
        Assert.Equal("run-1", document.RootElement.GetProperty("operationId").GetString());
        Assert.Equal("instance-1", document.RootElement.GetProperty("daemonInstanceId").GetString());
        Assert.Equal(7, document.RootElement.GetProperty("sequence").GetInt64());
        Assert.Equal(state, document.RootElement.GetProperty("state").GetString());
    }

    [Fact]
    public async Task UndrainedRequestMakesSessionUnavailableUntilRestart()
    {
        using var session = new Steam3Session(new TestConsole(), requestTimeout: TimeSpan.FromMilliseconds(1));
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var response = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var request = session.RequestAsync(() => response.Task);
        await session.RequestsUnavailable.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(session.IsAuthenticated);
        await Assert.ThrowsAsync<SteamPrefill.Models.Exceptions.SteamConnectionException>(() => session.RequestAsync(() => Task.FromResult(2)));
        response.TrySetResult(1);
        await Assert.ThrowsAsync<SteamPrefill.Models.Exceptions.SteamConnectionException>(() => request);
        await Assert.ThrowsAsync<SteamPrefill.Models.Exceptions.SteamConnectionException>(() => session.RequestAsync(() => Task.FromResult(3)));
    }

    [Fact]
    public async Task APrefillWithoutProtocolVersionIsRefusedAsOutdated()
    {
        using var commands = new SocketCommandInterface(0);
        using var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using var api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);

        var response = await InvokeAsync(commands, new CommandRequest { Id = "prefill-1", Type = "prefill" });

        Assert.False(response.Success);
        Assert.Equal("daemon-outdated", response.ErrorCode);
    }

    [Fact]
    public async Task ASecondStartIsRefusedWhileTheFirstRunsTerminalPublicationIsPending()
    {
        var previousLimit = Environment.GetEnvironmentVariable("PREFILL_MAX_RUNS");
        Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", "1");
        var publishing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using var api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
        try
        {
            var status = Assert.IsType<StatusData>((await InvokeAsync(commands, new CommandRequest { Type = "status" })).Data);
            Assert.Equal(1, status.MaxConcurrentRuns);
            var owner = (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(commands, "_prefillOperation").GetValue(commands)!;
            var firstId = Guid.NewGuid().ToString("D");
            var first = new RunProgress(firstId, status.DaemonInstanceId!, new RunOptions { AppIds = ["2000"], MaxConcurrency = 1 },
                async (snapshot, token) =>
                {
                    if (snapshot.State != "completed") return;
                    publishing.TrySetResult();
                    await release.Task.WaitAsync(token);
                }, sendTimeout: TimeSpan.FromSeconds(30));
            Assert.True((await owner.StartAsync(firstId, "fingerprint", first, _ => Task.CompletedTask)).Accepted);
            await publishing.Task.WaitAsync(TimeSpan.FromSeconds(5));

            var second = await InvokeAsync(commands, new CommandRequest
            {
                Id = Guid.NewGuid().ToString("D"),
                Type = "prefill",
                Parameters = new()
                {
                    ["protocolVersion"] = "2",
                    ["daemonInstanceId"] = status.DaemonInstanceId!,
                    ["appIds"] = "[2001]",
                    ["force"] = "true",
                    ["maxConcurrency"] = "1"
                }
            });
            Assert.Equal("run-limit", second.ErrorCode);
            Assert.True(owner.IsRunning);

            release.TrySetResult();
            await owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(owner.IsRunning);
        }
        finally
        {
            release.TrySetResult();
            Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", previousLimit);
        }
    }

    // A request's timeout used to start before it waited for its permit, so a run whose limit was lowered
    // timed out requests that were only queued behind the smaller wave.
    [Fact(Timeout = 60_000)]
    public async Task ALoweredLimitTimesEachRequestFromItsPermit()
    {
        // Twenty requests leave at least two waves of two that would start after the 1.5 s timeout had they been
        // timed from the start of their wait, so the slowest of them misses it by half a second or more.
        var failedRequests = await DownloadWithLimitLoweredFromEightToTwoAsync(HttpStatusCode.OK, TimeSpan.FromMilliseconds(500), 20);

        Assert.Empty(failedRequests);
    }

    // The source-down threshold is two waves of the limit the run has now, not the one it started with.
    [Fact(Timeout = 60_000)]
    public async Task ALoweredLimitMovesTheSourceDownThreshold()
    {
        var exception = await Assert.ThrowsAsync<TimeoutException>(() =>
            DownloadWithLimitLoweredFromEightToTwoAsync(HttpStatusCode.ServiceUnavailable, TimeSpan.Zero, 30));

        Assert.Contains("The first 4 requests", exception.Message, StringComparison.Ordinal);
    }

    private static async Task<ConcurrentBag<QueuedRequest>> DownloadWithLimitLoweredFromEightToTwoAsync(
        HttpStatusCode status, TimeSpan delay, int requests)
    {
        var console = new TestConsole();
        // A failed request discards its server, so the pool needs a source to refill from.
        var pool = new CdnPool(console, () => Task.FromResult(new[] { DaemonReliabilityTests.CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { DaemonReliabilityTests.CreateCdnServer("cdn-0") });
        using var budget = new RequestBudget(128);
        var options = new RunOptions { AppIds = ["1"], MaxConcurrency = 8 };
        var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
        // Lowered once the first request is out, while the rest of the first wave holds permits under the old limit.
        using var handler = new DownloadHandler(console, pool,
            new ChunkHandler(status, delay, () => budget.ChangeLimit(run.OperationId, 2)), "cache.invalid");
        // Three times one request, so a request timed from the start of its wait expires behind the earlier waves.
        typeof(DownloadHandler).GetField("_perRequestTimeout", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(handler, TimeSpan.FromSeconds(1.5));
        PrefillRun.Current.Value = run;
        var failedRequests = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx =>
        {
            failedRequests = await handler.AttemptDownloadAsync(ctx, "Downloading..",
                Enumerable.Range(0, requests).Select(_ => default(QueuedRequest)).ToList(), run.Arguments);
        });
        return failedRequests;
    }

    [Fact(Timeout = 30_000)]
    public async Task OwnedGamesAnswerWhileAnEstimateWaitsOnItsManifest()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        using var stop = new CancellationTokenSource();
        var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4100 }, cancellationToken: stop.Token);
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var owned = await harness.Manager.GetAllAvailableAppsAsync().WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal(4100u, Assert.Single(owned).AppId);
        Assert.False(estimate.IsCompleted);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => estimate);
    }

    [Fact(Timeout = 30_000)]
    public async Task CacheCheckAnswersWithinItsDeadlineWhileAnEstimateWaitsOnItsManifest()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        var checkedGame = harness.AddGame(4101);
        using var stop = new CancellationTokenSource();
        var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4100 }, cancellationToken: stop.Token);
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var result = await harness.Manager.CheckCacheStatusAsync(
            new List<CachedDepotInput> { new() { AppId = 4101, DepotId = checkedGame.Depots[0].DepotId, ManifestId = checkedGame.Depots[0].ManifestId!.Value } },
            appIds: new List<uint> { 4101 },
            scope: new List<CacheAppScope> { new() { AppId = 4101, Authority = CacheAuthority.Snapshot } },
            expiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(3),
            version: 2);

        var status = Assert.Single(result.Apps);
        Assert.Null(status.Reason);
        Assert.Equal(CacheOutcome.Current, status.Outcome);
        Assert.False(estimate.IsCompleted);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => estimate);
    }

    [Fact(Timeout = 60_000)]
    public async Task LibraryLoadBesideAnEstimateKeepsEveryDlcDepot()
    {
        IReadOnlyDictionary<uint, int> alone;
        using (var harness = new ManagerHarness(steamCatalog: true))
        {
            harness.ManifestReply.TrySetResult(OneChunkManifest());
            var pics = harness.Pics!;
            pics.AddGameWithDlc(4300, 4310);
            pics.AddGameWithDlc(4400, 4410);
            alone = (await harness.Manager.GetAllAvailableAppsAsync()).ToDictionary(app => app.AppId, app => app.Depots.Count);
        }
        Assert.Equal(2, alone[4300]);
        Assert.Equal(2, alone[4400]);

        using (var harness = new ManagerHarness(steamCatalog: true))
        {
            harness.ManifestReply.TrySetResult(OneChunkManifest());
            var pics = harness.Pics!;
            pics.AddGameWithDlc(4300, 4310);
            pics.AddGameWithDlc(4400, 4410);
            pics.Delay = TimeSpan.FromMilliseconds(50);
            var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4300, 4400 });
            var library = harness.Manager.GetAllAvailableAppsAsync();
            var together = (await library).ToDictionary(app => app.AppId, app => app.Depots.Count);
            await estimate;
            Assert.Equal(alone, together);
        }
    }

    // The account chain runs one request at a time in order, so a check started during a library load always
    // queues behind the load's requests already sent.  What it must not do is wait for the whole load: its own
    // request has to reach Steam before the load returns.
    [Fact(Timeout = 60_000)]
    public async Task CacheCheckRequestsTakeTurnsWithALibraryLoad()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        var pics = harness.Pics!;
        for (uint appId = 5000; appId < 5200; appId += 2) pics.AddGame(appId);
        pics.Delay = TimeSpan.FromMilliseconds(100);

        var library = harness.Manager.GetAllAvailableAppsAsync();
        // Read the log the moment the load finishes, before anything waiting on it can send another request.
        var sentWhileLibraryLoaded = library.ContinueWith(_ => pics.TokenRequests.ToList(),
            CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        await pics.FirstRequest.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var check = harness.Manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: new List<uint> { 5000 },
            scope: new List<CacheAppScope> { new() { AppId = 5000, Authority = CacheAuthority.Empty } },
            expiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(30),
            version: 2);
        Assert.Equal(100, (await library).Count);
        var sentBeforeLibraryReturned = await sentWhileLibraryLoaded;

        var status = Assert.Single((await check).Apps);
        Assert.Null(status.Reason);
        Assert.Equal(CacheOutcome.Outdated, status.Outcome);
        var order = string.Join(", ", pics.TokenRequests.Select(appIds => appIds.Count == 1 ? appIds[0].ToString(System.Globalization.CultureInfo.InvariantCulture) : appIds.Count + " apps"));
        Assert.True(sentBeforeLibraryReturned.Any(appIds => appIds.SequenceEqual(new uint[] { 5000 })),
            $"{sentBeforeLibraryReturned.Count} requests were sent before the load returned; order: {order}");
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheIsRefusedWhileAnEstimateWaitsOnItsManifest()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        var marker = ManagerHarness.WriteTempFile();
        using var stop = new CancellationTokenSource();
        var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4100 }, cancellationToken: stop.Token);
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var refused = await harness.ClearCacheAsync();

        Assert.False(refused.Success);
        Assert.Equal("cache-in-use", refused.ErrorCode);
        Assert.True(File.Exists(marker));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => estimate);
        Assert.True((await harness.ClearCacheAsync()).Success);
        Assert.False(File.Exists(marker));
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheIsRefusedWhileACacheCheckWaitsOnItsManifest()
    {
        using var harness = new ManagerHarness();
        var game = harness.AddGame(4100);
        var marker = ManagerHarness.WriteTempFile();
        using var stop = new CancellationTokenSource();
        var check = harness.Manager.CheckCacheStatusAsync(
            new List<CachedDepotInput> { new() { AppId = 4100, DepotId = game.Depots[0].DepotId, ManifestId = 1 } },
            stop.Token,
            appIds: new List<uint> { 4100 });
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var refused = await harness.ClearCacheAsync();

        Assert.False(refused.Success);
        Assert.Equal("cache-in-use", refused.ErrorCode);
        Assert.True(File.Exists(marker));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check);
        Assert.True((await harness.ClearCacheAsync()).Success);
        Assert.False(File.Exists(marker));
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheIsRefusedWhileAnotherCallerHoldsTheCatalogLock()
    {
        using var harness = new ManagerHarness();
        var marker = ManagerHarness.WriteTempFile();
        await harness.Catalog.AppDetailsLock.WaitAsync();
        try
        {
            Assert.False((await harness.ClearCacheAsync()).Success);
            Assert.True(File.Exists(marker));
        }
        finally { harness.Catalog.AppDetailsLock.Release(); }
        Assert.True((await harness.ClearCacheAsync()).Success);
        Assert.False(File.Exists(marker));
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheIsRefusedWhileAPrefillRuns()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        var status = await harness.StatusAsync();
        Assert.True((await InvokeAsync(harness.Commands, harness.PrefillRequest(status, 4100))).Success);
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var refused = await harness.ClearCacheAsync();

        Assert.False(refused.Success);
        Assert.Equal("prefill-active", refused.ErrorCode);
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheWithNothingRunningDeletesTheFolderAndLoadedApps()
    {
        using var harness = new ManagerHarness();
        var game = harness.AddGame(4100);
        harness.Catalog.LoadedAppInfos.TryAdd(4100, game);
        var marker = ManagerHarness.WriteTempFile();

        var cleared = await harness.ClearCacheAsync();

        Assert.True(cleared.Success);
        Assert.False(File.Exists(marker));
        Assert.Empty(harness.Catalog.LoadedAppInfos);
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheThatCannotDeleteTheFolderAnswersClearFailed()
    {
        using var harness = new ManagerHarness();
        var marker = ManagerHarness.WriteTempFile();
        try
        {
            SteamPrefillApi.DeleteDirectory = (_, _) => throw new IOException("Injected delete failure.");

            var failed = await harness.ClearCacheAsync();

            Assert.False(failed.Success);
            Assert.Equal("clear-failed", failed.ErrorCode);
            Assert.True(File.Exists(marker));
        }
        finally
        {
            SteamPrefillApi.DeleteDirectory = Directory.Delete;
            File.Delete(marker);
        }
    }

    [Fact(Timeout = 30_000)]
    public async Task ClearCacheIsRefusedWhileAnEstimateLoadsDlcDetails()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        var pics = harness.Pics!;
        pics.AddGameWithDlc(4300, 4310);
        pics.HoldWhenRequested(4310);
        var marker = ManagerHarness.WriteTempFile();
        var estimate = harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4300 });
        await pics.Held.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var refused = await harness.ClearCacheAsync();

        Assert.False(refused.Success);
        Assert.Equal("cache-in-use", refused.ErrorCode);
        Assert.True(File.Exists(marker));
        pics.Release.TrySetResult();
        var status = Assert.Single(await estimate.WaitAsync(TimeSpan.FromSeconds(10)));
        // One chunk of 3 bytes for the game's depot and one for the DLC's.
        Assert.Equal(6, status.DownloadSize);
        Assert.True((await harness.ClearCacheAsync()).Success);
    }

    [Fact(Timeout = 60_000)]
    public async Task RequestsThatEndWithoutAManifestPhaseNeverBlockClearCache()
    {
        using var harness = new ManagerHarness();
        var outdated = harness.AddGame(4100);
        harness.AddGame(4102, ownDepot: false);

        await harness.Manager.CheckCacheStatusAsync(
            new List<CachedDepotInput> { new() { AppId = 4100, DepotId = outdated.Depots[0].DepotId, ManifestId = 1 } },
            appIds: new List<uint> { 4100 },
            scope: new List<CacheAppScope> { new() { AppId = 4100, Authority = CacheAuthority.Snapshot } },
            version: 2);
        await harness.AssertClearCacheDeletesAsync();

        var filtered = Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4102 }));
        Assert.True(filtered.IsUnsupportedOs);
        await harness.AssertClearCacheDeletesAsync();

        var status = await harness.StatusAsync();
        using (harness.Claims.TryClaim("another-run", new[] { "depot:" + outdated.Depots[0].DepotId }))
        {
            var run = harness.PrefillRequest(status, 4100);
            Assert.True((await InvokeAsync(harness.Commands, run)).Success);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal("skippedOverlap", harness.Owner.GetOperation(run.Id)!.Reason);
        }
        await harness.AssertClearCacheDeletesAsync();
    }

    [Fact(Timeout = 60_000)]
    public async Task PrefillModeAndGenerationReachTheChunkPlan()
    {
        using var harness = new ManagerHarness();
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        harness.AddGame(4100);
        var status = await harness.StatusAsync();

        async Task<int> ChunkRequestsAsync(params (string Key, string Value)[] parameters)
        {
            var before = harness.Chunks.Requests;
            var run = harness.PrefillRequest(status, 4100);
            foreach (var (key, value) in parameters) run.Parameters![key] = value;
            var response = await InvokeAsync(harness.Commands, run);
            Assert.True(response.Success, response.Error);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal("completed", harness.Owner.GetOperation(run.Id)!.State);
            return harness.Chunks.Requests - before;
        }

        // The full run commits the baseline that the incremental runs below compare against.
        Assert.Equal(1, await ChunkRequestsAsync());
        Assert.Equal(0, await ChunkRequestsAsync(("mode", "incremental")));
        Assert.Equal(1, await ChunkRequestsAsync(("mode", "incremental"), ("force", "true")));
        Assert.Equal(1, await ChunkRequestsAsync(("mode", "incremental"), ("cacheGeneration", "other")));
    }

    [Fact(Timeout = 60_000)]
    public async Task PrefillRefusesAnUnknownModeOrAnUnsafeCacheGeneration()
    {
        using var harness = new ManagerHarness();
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        harness.AddGame(4100);
        var status = await harness.StatusAsync();

        async Task<CommandResponse> StartAsync(CommandRequest run)
        {
            var response = await InvokeAsync(harness.Commands, run);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            return response;
        }

        CommandRequest With(string key, string value)
        {
            var run = harness.PrefillRequest(status, 4100);
            run.Parameters![key] = value;
            return run;
        }

        Assert.Equal("invalid-mode", (await StartAsync(With("mode", "nightly"))).ErrorCode);
        foreach (var generation in new[] { "../x", ".", "..", "", new string('a', 65) })
            Assert.Equal("invalid-cache-generation", (await StartAsync(With("cacheGeneration", generation))).ErrorCode);
        Assert.True((await StartAsync(With("cacheGeneration", new string('a', 60) + "._-9"))).Success);

        var first = harness.PrefillRequest(status, 4100);
        Assert.True((await StartAsync(first)).Success);
        var changed = new CommandRequest { Id = first.Id, Type = "prefill", Parameters = new(first.Parameters!) { ["mode"] = "incremental" } };
        Assert.Equal("operation-conflict", (await StartAsync(changed)).ErrorCode);
    }

    [Fact(Timeout = 30_000)]
    public async Task BootstrapWithoutSuccessHistoryReportsThatNoBaselineWasWritten()
    {
        using var harness = new ManagerHarness();
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        harness.AddGame(4100);
        var status = await harness.StatusAsync();
        var run = harness.PrefillRequest(status, 4100);
        run.Parameters!["mode"] = "bootstrap";

        Assert.True((await InvokeAsync(harness.Commands, run)).Success);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        var page = Assert.IsType<PrefillPage>((await InvokeAsync(harness.Commands, new CommandRequest
        {
            Type = "get-operation",
            Parameters = new() { ["operationId"] = run.Id, ["daemonInstanceId"] = status.DaemonInstanceId! }
        })).Data);
        var item = Assert.Single(page.Items);
        Assert.Equal("skipped", item.Result);
        Assert.Equal("noBaseline", item.Reason);
        Assert.Equal(0, harness.Chunks.Requests);
    }

    // The 40 second limit has to count from when the chain sends the request, not from when it joins the queue.
    [Fact(Timeout = 120_000)]
    public async Task AppDetailsRequestQueuedBehindAnotherRequestStillReturnsTheApp()
    {
        using var session = new Steam3Session(new TestConsole(), requestTimeout: TimeSpan.FromSeconds(90));
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var pics = new PicsCatalog(session);
        pics.AddGame(222);
        var handler = pics.CreateHandler(new TestConsole());

        var held = session.RequestAsync(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(46));
            return 0;
        });
        var app = await handler.GetAppInfoAsync(222);

        Assert.Equal(222u, app.AppId);
        await held;
    }

    internal static DepotManifest OneChunkManifest() => new()
    {
        Files = new List<DepotManifest.FileData>
        {
            new() { Chunks = new List<DepotManifest.ChunkData> { new() { ChunkID = new byte[20], CompressedLength = 3 } } }
        }
    };

    // A manager whose Steam catalog and manifest downloads are answered by the test.  The depot handler is built
    // on the same catalog the manager gets, so both share one app-details lock as they do in production.
    internal sealed class ManagerHarness : IDisposable
    {
        private readonly string _directory = Path.Combine(Path.GetTempPath(), "steam-harness-" + Guid.NewGuid().ToString("N"));
        private readonly Dictionary<uint, AppInfo> _apps = new();
        private readonly SteamPrefillApi _api;

        // With steamServers given, the pool starts with those servers and every refill gets the same list from Steam.
        // With manifestDownload given, each manifest download answers with what it returns for the depot, instead of
        // every download waiting on ManifestReply.
        internal ManagerHarness(bool steamCatalog = false, int port = 0,
            Func<DepotInfo, Task<ulong>>? manifestCode = null, TimeProvider? clock = null, Server[]? steamServers = null,
            Func<DepotInfo, Task<DepotManifest>>? manifestDownload = null,
            Func<SteamKit2.Internal.CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<SteamKit2.Internal.CPlayer_GetOwnedGames_Response>>>? requestOwnedGamesAsync = null)
        {
            Directory.CreateDirectory(_directory);
            Session = new Steam3Session(new TestConsole());
            typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(Session, true);
            var console = new ApiConsoleAdapter(new StaticAuthProvider("test", "test"), NullProgress.Instance);
            Pics = steamCatalog ? new PicsCatalog(Session) : null;
            Catalog = Pics?.CreateHandler(console, requestOwnedGamesAsync) ?? MockCatalog(console);
            CdnPool pool;
            if (steamServers == null)
            {
                var servers = Enumerable.Range(0, 8).Select(index => DaemonReliabilityTests.CreateCdnServer("cdn-" + index));
                pool = new CdnPool(console, new ConcurrentStack<Server>(servers));
            }
            else
            {
                pool = new CdnPool(console, () => Task.FromResult(steamServers));
                pool.AvailableServerEndpoints = new ConcurrentStack<Server>(steamServers);
            }
            Pool = pool;
            var manifests = new ManifestHandler(console, pool, manifestCode ?? (_ => Task.FromResult(1UL)), (depot, _, _) =>
            {
                ManifestRequested.TrySetResult();
                ManifestRequests.Release();
                return manifestDownload?.Invoke(depot) ?? ManifestReply.Task;
            });
            Baselines = new IncrementalBaselineStore(Path.Combine(_directory, "incremental"));
            var depotHandler = new DepotHandler(Session, Catalog, manifests, Path.Combine(_directory, "success.json"), baselineStore: Baselines);
            Manager = new SteamManager(console, new DownloadArguments(), Session, cdnPool: pool, appInfoHandler: Catalog,
                depotHandler: depotHandler, download: sink => new DownloadHandler(console, pool, Chunks, "cache.invalid", sink),
                clock: clock);
            _api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
            typeof(SteamPrefillApi).GetField("_steamManager", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(_api, Manager);
            typeof(SteamPrefillApi).GetField("_isInitialized", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(_api, true);
            Commands = new SocketCommandInterface(port);
            typeof(SocketCommandInterface).GetField("_api", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(Commands, _api);
        }

        internal Steam3Session Session { get; }
        internal PicsCatalog? Pics { get; }
        internal AppInfoHandler Catalog { get; }
        internal SteamManager Manager { get; }
        internal SocketCommandInterface Commands { get; }
        internal CdnPool Pool { get; }
        internal IncrementalBaselineStore Baselines { get; }
        internal ChunkHandler Chunks { get; } = new(HttpStatusCode.OK, TimeSpan.Zero);
        internal TaskCompletionSource ManifestRequested { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        // Released once for every manifest download sent, so a test can wait for a number of them.
        internal SemaphoreSlim ManifestRequests { get; } = new(0);
        internal TaskCompletionSource<DepotManifest> ManifestReply { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal ItemClaims Claims => (ItemClaims)DaemonReliabilityTests.PrivateField(Commands, "_claims").GetValue(Commands)!;
        internal OwnedOperationCoordinator Owner => (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(Commands, "_prefillOperation").GetValue(Commands)!;

        internal AppInfo AddGame(uint appId, bool ownDepot = true)
        {
            var game = new AppInfo(Session, appId, new KeyValue { Children = { new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "Game " + appId) } } } });
            var depotId = appId + 1;
            game.Depots.Add(new DepotInfo(new KeyValue(depotId.ToString(System.Globalization.CultureInfo.InvariantCulture)), appId) { ManifestId = (ulong)Random.Shared.NextInt64(2, long.MaxValue) });
            Session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
            if (ownDepot) Session.LicenseManager._userLicenses.OwnedDepotIds.Add(depotId);
            _apps.Add(appId, game);
            return game;
        }

        // The app's depot holds a baseline in the request's generation, and the request names an older manifest than
        // Steam's current one, so the check proves it Outdated and then sizes the update.
        internal uint AddOutdatedGame(uint appId, string generation)
        {
            var depotId = AddGame(appId).Depots[0].DepotId;
            Baselines.Commit(new[] { IncrementalBaselineStoreTests.CreateManifest(depotId, 1, ("chunk", 5)) }, generation);
            return depotId;
        }

        // A version 2 snapshot check of apps added with AddOutdatedGame, each naming the older manifest its baseline holds.
        internal Task<CacheStatusResult> CheckOutdatedAsync(IReadOnlyCollection<uint> apps, DateTimeOffset expiresAtUtc,
            string generation, CancellationToken cancellationToken = default) =>
            Manager.CheckCacheStatusAsync(
                apps.Select(app => new CachedDepotInput { AppId = app, DepotId = _apps[app].Depots[0].DepotId, ManifestId = 1 }).ToList(),
                cancellationToken,
                appIds: apps.ToList(),
                scope: apps.Select(app => new CacheAppScope { AppId = app, Authority = CacheAuthority.Snapshot }).ToList(),
                expiresAtUtc: expiresAtUtc,
                version: 2,
                cacheGeneration: generation);

        internal static string WriteTempFile()
        {
            Directory.CreateDirectory(AppConfig.TempDir);
            var path = Path.Combine(AppConfig.TempDir, "held-" + Guid.NewGuid().ToString("N") + ".bin");
            File.WriteAllBytes(path, new byte[] { 1 });
            return path;
        }

        internal Task<CommandResponse> ClearCacheAsync() =>
            InvokeAsync(Commands, new CommandRequest { Id = Guid.NewGuid().ToString("D"), Type = "clear-cache" });

        internal async Task AssertClearCacheDeletesAsync()
        {
            var marker = WriteTempFile();
            Assert.True((await ClearCacheAsync()).Success);
            Assert.False(File.Exists(marker));
        }

        internal async Task<StatusData> StatusAsync() =>
            Assert.IsType<StatusData>((await InvokeAsync(Commands, new CommandRequest { Type = "status" })).Data);

        internal CommandRequest PrefillRequest(StatusData status, uint appId) => new()
        {
            Id = Guid.NewGuid().ToString("D"),
            Type = "prefill",
            Parameters = new()
            {
                ["protocolVersion"] = "2",
                ["daemonInstanceId"] = status.DaemonInstanceId!,
                ["appIds"] = "[" + appId + "]",
                ["maxConcurrency"] = "1",
                ["cachedDepots"] = "[]"
            }
        };

        internal static string Json(params uint[] appIds) => JsonSerializer.Serialize(appIds);

        internal Task<CommandResponse> ListAsync() => InvokeAsync(Commands, new CommandRequest { Type = "get-owned-games" });

        internal async Task<PrefillPage> RunAsync(params (string Key, string Value)[] options) => await EndRunAsync(await StartRunAsync(options));

        internal async Task<CommandRequest> StartRunAsync(params (string Key, string Value)[] options)
        {
            CommandRequest run = PrefillRequest(await StatusAsync(), 0);
            run.Parameters!.Remove("appIds");
            foreach ((string key, string value) in options)
            {
                run.Parameters[key] = value;
            }
            CommandResponse accepted = await InvokeAsync(Commands, run);
            Assert.True(accepted.Success, accepted.Error);
            return run;
        }

        // Asks for the run by its number, so another run beside it does not matter.
        internal async Task<PrefillPage> EndRunAsync(CommandRequest run)
        {
            Stopwatch waited = Stopwatch.StartNew();
            while (Owner.GetOperation(run.Id)!.State is string state and not ("completed" or "failed" or "canceled"))
            {
                Assert.True(waited.Elapsed < TimeSpan.FromSeconds(40), $"The run did not end within 40 seconds; it is still {state}.");
                await Task.Delay(20);
            }
            CommandResponse page = await InvokeAsync(Commands, new CommandRequest { Type = "get-operation", Parameters = ParametersFor(run) });
            return Assert.IsType<PrefillPage>(page.Data);
        }

        internal static Dictionary<string, string> ParametersFor(CommandRequest run) => new()
        {
            ["operationId"] = run.Id,
            ["daemonInstanceId"] = run.Parameters!["daemonInstanceId"]
        };

        private AppInfoHandler MockCatalog(IAnsiConsole console)
        {
            var catalog = new Mock<AppInfoHandler>(console, Session, Session.LicenseManager);
            catalog.Setup(handler => handler.RetrieveAppMetadataAsync(It.IsAny<List<uint>>(), It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
            catalog.Setup(handler => handler.GetAvailableGamesByIdAsync(It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
                .Returns((List<uint> ids, CancellationToken _) => Task.FromResult(ids.Where(_apps.ContainsKey).Select(id => _apps[id]).ToList()));
            catalog.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
                .Returns((uint id, CancellationToken _) => Task.FromResult(_apps[id]));
            return catalog.Object;
        }

        public void Dispose()
        {
            ManifestReply.TrySetCanceled();
            Pics?.Release.TrySetResult();
            Commands.Dispose();
            _api.Dispose();
            Directory.Delete(_directory, true);
        }
    }

    // Steam's app catalog answered from KeyValues the test writes, on the session's real request chain.
    internal sealed class PicsCatalog(Steam3Session session)
    {
        private readonly ConcurrentDictionary<uint, KeyValue> _apps = new();
        private readonly ConcurrentDictionary<uint, KeyValue> _packages = new();
        private uint? _holdFor;

        internal bool Complete { get; set; } = true;

        internal uint? OmitAppId { get; set; }

        internal TimeSpan Delay { get; set; }
        // The app ids of every access-token request, in the order the chain sent them.
        internal ConcurrentQueue<List<uint>> TokenRequests { get; } = new();
        internal TaskCompletionSource FirstRequest { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Held { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal void HoldWhenRequested(uint appId) => _holdFor = appId;

        internal void AddGame(uint appId, string? releaseState = null) => Add(appId, "game", appId + 1, dlcAppId: null, releaseState: releaseState);

        internal void AddApp(uint appId, KeyValue values)
        {
            _apps[appId] = values;
            session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
            foreach (KeyValue depot in values["depots"].Children)
            {
                if (uint.TryParse(depot.Name, out uint depotId))
                {
                    session.LicenseManager._userLicenses.OwnedDepotIds.Add(depotId);
                }
            }
        }

        internal void AddPackage(uint packageId, KeyValue keyValues) => _packages[packageId] = keyValues;

        internal void AddGameWithDlc(uint appId, uint dlcAppId)
        {
            Add(appId, "game", appId + 1, dlcAppId);
            Add(dlcAppId, "dlc", dlcAppId + 1, dlcAppId: null);
        }

        internal void AddGameWithSharedDepot(uint appId, uint sharedAppId, uint sharedDepotId)
        {
            var common = new KeyValue("common") { Children = { new KeyValue("type", "game"), new KeyValue("name", "App " + appId) } };
            var depot = new KeyValue(sharedDepotId.ToString(System.Globalization.CultureInfo.InvariantCulture))
            {
                Children = { new KeyValue("depotfromapp", sharedAppId.ToString(System.Globalization.CultureInfo.InvariantCulture)) }
            };
            _apps[appId] = new KeyValue("appinfo") { Children = { common, new KeyValue("depots") { Children = { depot } } } };
            session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
            Add(sharedAppId, "tool", sharedDepotId, dlcAppId: null);
        }

        internal AppInfoHandler CreateHandler(IAnsiConsole console,
            Func<SteamKit2.Internal.CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<SteamKit2.Internal.CPlayer_GetOwnedGames_Response>>>? requestOwnedGamesAsync = null) =>
            new(console, session, session.LicenseManager, TokensAsync, ProductsAsync, requestOwnedGamesAsync);

        private void Add(uint appId, string type, uint depotId, uint? dlcAppId, string? releaseState = null)
        {
            var common = new KeyValue("common") { Children = { new KeyValue("type", type), new KeyValue("name", "App " + appId) } };
            if (dlcAppId != null) common.Children.Add(new KeyValue("listofdlc", dlcAppId.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            if (releaseState != null) common.Children.Add(new KeyValue("releasestate", releaseState));
            var manifest = new KeyValue("public") { Children = { new KeyValue("gid", Random.Shared.NextInt64(2, long.MaxValue).ToString(System.Globalization.CultureInfo.InvariantCulture)) } };
            var depot = new KeyValue(depotId.ToString(System.Globalization.CultureInfo.InvariantCulture)) { Children = { new KeyValue("manifests") { Children = { manifest } } } };
            _apps[appId] = new KeyValue("appinfo") { Children = { common, new KeyValue("depots") { Children = { depot } } } };
            session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
            session.LicenseManager._userLicenses.OwnedDepotIds.Add(depotId);
        }

        private async Task<SteamApps.PICSTokensCallback> TokensAsync(List<uint> appIds)
        {
            TokenRequests.Enqueue(appIds.ToList());
            FirstRequest.TrySetResult();
            if (_holdFor is uint held && appIds.Contains(held))
            {
                Held.TrySetResult();
                await Release.Task;
            }
            await Task.Delay(Delay);
            return AppSteamLeavesOutTests.CreateEmptyTokensCallback();
        }

        internal async Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> ProductsAsync(List<SteamApps.PICSRequest> requests)
        {
            await Task.Delay(Delay);
            Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> answeredApps = BuildProducts(requests, _apps);
            if (OmitAppId is uint omittedAppId)
            {
                answeredApps.Remove(omittedAppId);
            }
            Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> answeredPackages = BuildProducts(requests, _packages);
            SteamApps.PICSProductInfoCallback callback = AppSteamLeavesOutTests.CreateProductCallback(answeredApps, answeredPackages);
            var result = (AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet));
            typeof(AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet).GetProperty(nameof(AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet.Complete))!.SetValue(result, Complete);
            typeof(AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet).GetProperty(nameof(AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet.Results))!
                .SetValue(result, new System.Collections.ObjectModel.ReadOnlyCollection<SteamApps.PICSProductInfoCallback>(new[] { callback }));
            return result;
        }

        // The manifest Steam names now for an app's depot.
        internal async Task<ulong> ManifestAsync(uint appId, uint depotId)
        {
            AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet answer = await ProductsAsync([new SteamApps.PICSRequest(appId)]);
            return answer.Results!.Single().Apps[appId].KeyValues["depots"][$"{depotId}"]["manifests"]["public"]["gid"].AsUnsignedLong();
        }

        private static Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> BuildProducts(
            List<SteamApps.PICSRequest> requests,
            ConcurrentDictionary<uint, KeyValue> source)
        {
            var answered = new Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo>();
            foreach (SteamApps.PICSRequest request in requests.Where(request => source.ContainsKey(request.ID)))
            {
                var item = (SteamApps.PICSProductInfoCallback.PICSProductInfo)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamApps.PICSProductInfoCallback.PICSProductInfo));
                typeof(SteamApps.PICSProductInfoCallback.PICSProductInfo).GetProperty(nameof(SteamApps.PICSProductInfoCallback.PICSProductInfo.ID))!.SetValue(item, request.ID);
                typeof(SteamApps.PICSProductInfoCallback.PICSProductInfo).GetProperty(nameof(SteamApps.PICSProductInfoCallback.PICSProductInfo.KeyValues))!.SetValue(item, source[request.ID]);
                answered[request.ID] = item;
            }
            return answered;
        }
    }

    // The resolver caches its first answer for the whole process (LancacheIpResolver._detectedServer), so the
    // address must be in place before any test resolves, and an IP literal skips DNS.  Nothing listens on port 80
    // in the test container, so a run's start request fails at once, logs its warning and the run goes on.
#pragma warning disable CA2255 // A test assembly has no entry point to set the address from.
    [System.Runtime.CompilerServices.ModuleInitializer]
#pragma warning restore CA2255
    internal static void UseLoopbackCache()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("LANCACHE_IP")))
            Environment.SetEnvironmentVariable("LANCACHE_IP", "127.0.0.1");
    }

    internal static Task<CommandResponse> InvokeAsync(SocketCommandInterface commands, CommandRequest request) =>
        (Task<CommandResponse>)typeof(SocketCommandInterface).GetMethod("HandleCommandAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(commands, new object[] { request, CancellationToken.None })!;

    internal static async Task WaitUntilAsync(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    private sealed class BodyHandler(TaskCompletionSource[] entered, TaskCompletionSource release, int[] disposed, int[] sent) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var index = int.Parse(request.RequestUri!.Segments[2].Trim('/')) - 2000;
            Interlocked.Increment(ref sent[index]);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new BodyStream(entered[index], release, disposed, index)) });
        }
    }

    // A cache stand-in that answers every chunk after a fixed delay with the status the test picks.
    internal sealed class ChunkHandler(HttpStatusCode status, TimeSpan delay, Action? afterFirstRequest = null) : HttpMessageHandler
    {
        private int _requests;
        internal int Requests => Volatile.Read(ref _requests);

        // How many bytes the answer to each request holds, given the request's number.  OneChunkManifest's chunk has 3.
        internal Func<int, int> AnswerLength { get; set; } = _ => 3;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            int number = Interlocked.Increment(ref _requests);
            if (number == 1)
            {
                afterFirstRequest?.Invoke();
            }
            await Task.Delay(delay, cancellationToken);
            return new HttpResponseMessage(status) { Content = new ByteArrayContent(new byte[AnswerLength(number)]) };
        }
    }

    internal sealed class BodyStream(TaskCompletionSource entered, TaskCompletionSource release, int[] disposed, int index) : Stream
    {
        private int _read;
        private bool _disposed;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => 3;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_read++ == 0)
            {
                buffer.Span[0] = 0;
                return 1;
            }
            entered.TrySetResult();
            await release.Task.WaitAsync(cancellationToken);
            if (_read > 2) return 0;
            buffer.Span[..2].Clear();
            return 2;
        }
        protected override void Dispose(bool disposing)
        {
            if (!_disposed) { _disposed = true; Interlocked.Increment(ref disposed[index]); }
            base.Dispose(disposing);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
