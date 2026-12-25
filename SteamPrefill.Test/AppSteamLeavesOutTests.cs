using System.Collections;
using System.Diagnostics;
using System.Reflection;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class AppSteamLeavesOutTests
{
    private const uint ListedAppId = 222;
    private const uint UnlistedAppId = 333;

    // Steam answers a details request and leaves the app out of its answer.  Asking again on the account chain gets the
    // same answer and holds the chain for every other caller, so the app's details are asked for once, and the read
    // fails instead of returning an app.
    [Fact(Timeout = 60_000)]
    public async Task AppSteamLeavesOut_IsAskedForOnceAndFails()
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var pics = new PicsCatalog(session);
        pics.AddGame(ListedAppId);
        var handler = pics.CreateHandler(new TestConsole());

        var failure = await Record.ExceptionAsync(() => handler.GetAppInfoAsync(UnlistedAppId));

        var asked = pics.TokenRequests.Count(request => request.Contains(UnlistedAppId));
        Assert.True(failure != null && asked == 1,
            $"an app Steam left out of its answer was asked for {asked} times on the account chain, and the read ended "
            + (failure == null ? "with an app" : $"with {failure.GetType().Name}: {failure.Message}"));
    }

    [Fact(Timeout = 60_000)]
    public async Task CutOffAnswerDuringPrefill_ReportsGameDetailsUnavailableAndStoresNothing()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        uint[] appIds = CreateTenAppIds();
        foreach (uint appId in appIds)
        {
            harness.Pics!.AddGame(appId);
        }
        harness.Pics!.Complete = false;
        harness.Pics.OmitAppId = UnlistedAppId;
        StatusData status = await harness.StatusAsync();
        CommandRequest request = harness.PrefillRequest(status, ListedAppId);
        request.Parameters!["appIds"] = "[" + string.Join(",", appIds) + "]";

        CommandResponse accepted = await InvokeAsync(harness.Commands, request);
        Assert.True(accepted.Success, accepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        LancachePrefill.Common.RunSnapshot operation = harness.Owner.GetOperation(request.Id)!;
        Assert.Equal("failed", operation.State);
        Assert.Equal("game-details-unavailable", operation.Reason);
        Assert.Empty(harness.Catalog.LoadedAppInfos);
        Assert.Equal(0, harness.Chunks.Requests);
    }

    [Fact(Timeout = 60_000)]
    public async Task CutOffAnswerDuringCacheCheck_ReportsGameDetailsUnavailableAndKeepsOlderCopy()
    {
        using var harness = new ManagerHarness(steamCatalog: true);
        uint[] appIds = CreateTenAppIds();
        foreach (uint appId in appIds)
        {
            harness.Pics!.AddGame(appId);
        }
        AppInfo olderCopy = await harness.Catalog.GetAppInfoAsync(ListedAppId);
        harness.Pics!.Complete = false;
        harness.Pics.OmitAppId = UnlistedAppId;

        CommandResponse response = await InvokeAsync(harness.Commands, new CommandRequest
        {
            Id = "check-cutoff-1",
            Type = "check-cache-status",
            Parameters = new Dictionary<string, string>
            {
                ["appIds"] = "[" + string.Join(",", appIds) + "]",
                ["cachedDepots"] = $"[{{\"appId\":{ListedAppId},\"depotId\":{ListedAppId + 1},\"manifestId\":\"1\"}}]"
            }
        });

        Assert.False(response.Success);
        Assert.Equal("game-details-unavailable", response.ErrorCode);
        Assert.Equal("Steam did not return game details. Try again.", response.Error);
        Assert.Same(olderCopy, harness.Catalog.LoadedAppInfos[ListedAppId]);
    }

    [Fact(Timeout = 60_000)]
    public async Task SilentSteamForTenGames_SendsOneRequestAndFails()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        List<uint> appIds = CreateTenAppIds().ToList();
        foreach (uint appId in appIds)
        {
            session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
        }
        int tokenRequests = 0;
        var handler = new AppInfoHandler(
            new TestConsole(),
            session,
            session.LicenseManager,
            _ =>
            {
                Interlocked.Increment(ref tokenRequests);
                return Task.FromCanceled<SteamApps.PICSTokensCallback>(new CancellationToken(true));
            });

        SteamConnectionException error = await Assert.ThrowsAsync<SteamConnectionException>(
            () => handler.RetrieveAppMetadataAsync(appIds));

        Assert.Equal(SteamFailure.GameDetailsUnavailable, error.Failure);
        Assert.Equal(1, tokenRequests);
    }

    [Fact(Timeout = 60_000)]
    public async Task SteamJobsAnsweringAfterTenSeconds_Succeed()
    {
        (SteamClient tokensClient, object tokensManager) = CreateConnectedTimedClient();
        (SteamClient detailsClient, object detailsManager) = CreateConnectedTimedClient();
        (SteamClient ownedClient, object ownedManager) = CreateConnectedTimedClient();
        try
        {
            var tokensJob = new AsyncJob<SteamApps.PICSTokensCallback>(tokensClient, tokensClient.GetNextJobID());
            Task<SteamApps.PICSTokensCallback> tokensTask = tokensJob.ToTask();
            AppInfoHandler.LimitJobTimeout(tokensJob, tokensTask);

            var detailsJob = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(detailsClient, detailsClient.GetNextJobID(), _ => true);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> detailsTask = detailsJob.ToTask();
            AppInfoHandler.LimitJobTimeout(detailsJob, detailsTask);

            var ownedJob = new AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>(ownedClient, ownedClient.GetNextJobID());
            Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>> ownedTask = ownedJob.ToTask();
            AppInfoHandler.LimitJobTimeout(ownedJob, ownedTask);

            await Task.Delay(TimeSpan.FromSeconds(12));

            PostCallback(tokensClient, tokensJob.JobID, CreateEmptyTokensCallback());
            PostCallback(detailsClient, detailsJob.JobID, CreateEmptyProductCallback());
            PostCallback(ownedClient, ownedJob.JobID, CreateOwnedGamesCallback());

            await Task.WhenAll(tokensTask, detailsTask, ownedTask).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True((await detailsTask).Complete);
        }
        finally
        {
            SetJobTimeoutsEnabled(tokensManager, false);
            SetJobTimeoutsEnabled(detailsManager, false);
            SetJobTimeoutsEnabled(ownedManager, false);
        }
    }

    [Fact(Timeout = 90_000)]
    public async Task SilentPartialAndHeartbeatingJobs_EndBeforeSessionTimer()
    {
        (SteamClient silentClient, object silentManager) = CreateConnectedTimedClient();
        (SteamClient partialClient, object partialManager) = CreateConnectedTimedClient();
        (SteamClient heartbeatClient, object heartbeatManager) = CreateConnectedTimedClient();
        using var stopHeartbeats = new CancellationTokenSource();
        Task heartbeatLoop = Task.CompletedTask;
        try
        {
            var stopwatch = Stopwatch.StartNew();

            var silentJob = new AsyncJob<SteamApps.PICSTokensCallback>(silentClient, silentClient.GetNextJobID());
            Task<SteamApps.PICSTokensCallback> silentTask = silentJob.ToTask();
            AppInfoHandler.LimitJobTimeout(silentJob, silentTask);

            bool finishPartial = false;
            var partialJob = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(partialClient, partialClient.GetNextJobID(), _ => finishPartial);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> partialTask = partialJob.ToTask();
            AppInfoHandler.LimitJobTimeout(partialJob, partialTask);

            bool finishHeartbeat = false;
            var heartbeatJob = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(heartbeatClient, heartbeatClient.GetNextJobID(), _ => finishHeartbeat);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> heartbeatTask = heartbeatJob.ToTask();
            AppInfoHandler.LimitJobTimeout(heartbeatJob, heartbeatTask);

            await Task.Delay(TimeSpan.FromSeconds(1));
            PostCallback(partialClient, partialJob.JobID, CreateEmptyProductCallback());
            PostCallback(heartbeatClient, heartbeatJob.JobID, CreateEmptyProductCallback());
            heartbeatLoop = SendHeartbeatsAsync(heartbeatJob, heartbeatTask, stopHeartbeats.Token);

            Task<Exception?> silentCheck = Record.ExceptionAsync(() => Assert.ThrowsAnyAsync<OperationCanceledException>(() => silentTask.WaitAsync(TimeSpan.FromSeconds(44))));
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> partialWait = partialTask.WaitAsync(TimeSpan.FromSeconds(44));
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> heartbeatWait = heartbeatTask.WaitAsync(TimeSpan.FromSeconds(44));

            await Task.WhenAll(silentCheck, partialWait, heartbeatWait);
            Assert.Null(await silentCheck);
            Assert.False((await partialWait).Complete);
            Assert.False((await heartbeatWait).Complete);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(45), $"jobs ended after {stopwatch.Elapsed}");
        }
        finally
        {
            stopHeartbeats.Cancel();
            await heartbeatLoop;
            SetJobTimeoutsEnabled(silentManager, false);
            SetJobTimeoutsEnabled(partialManager, false);
            SetJobTimeoutsEnabled(heartbeatManager, false);
        }
    }

    // The other limit tests build their own jobs; this one reads the limit on the jobs the product sends.
    [Fact]
    public void ProductRequests_EachLimitTheirSteamJob()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        SetConnected(client);
        object jobManager = typeof(SteamClient).GetField("jobManager", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        var activeJobs = (IDictionary)jobManager.GetType().GetField("asyncJobs", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(jobManager)!;
        var handler = new AppInfoHandler(new TestConsole(), session, session.LicenseManager);
        var requestTokens = (Func<List<uint>, Task<SteamApps.PICSTokensCallback>>)
            DaemonReliabilityTests.PrivateField(handler, "_requestAccessTokensAsync").GetValue(handler)!;
        var requestApps = (Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>)
            DaemonReliabilityTests.PrivateField(handler, "_requestProductsAsync").GetValue(handler)!;
        var requestOwnedGames = (Func<CPlayer_GetOwnedGames_Request, Task<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>>)
            DaemonReliabilityTests.PrivateField(handler, "_requestOwnedGamesAsync").GetValue(handler)!;
        var requestPackages = (Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>)
            DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").GetValue(session.LicenseManager)!;
        try
        {
            _ = requestTokens([ListedAppId]);
            _ = requestApps([new SteamApps.PICSRequest(ListedAppId)]);
            _ = requestOwnedGames(new CPlayer_GetOwnedGames_Request());
            _ = requestPackages([new SteamApps.PICSRequest(ListedAppId)]);

            AsyncJob[] jobs = activeJobs.Values.Cast<AsyncJob>().ToArray();
            Assert.Equal(4, jobs.Length);
            Assert.All(jobs, job => Assert.Equal(TimeSpan.FromSeconds(40), job.Timeout));
        }
        finally
        {
            // An open job would keep its limit timer running after the test.
            jobManager.GetType().GetMethod("CancelPendingJobs", BindingFlags.Instance | BindingFlags.Public)!.Invoke(jobManager, null);
        }
    }

    [Fact(Timeout = 90_000)]
    public async Task CallerCancelsDuringSilentJob_AccountStaysSignedIn()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        (SteamClient client, object jobManager) = CreateConnectedTimedClient();
        using var stopHeartbeats = new CancellationTokenSource();
        using var callerCts = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<SteamApps.PICSTokensCallback>? jobTask = null;
        Task heartbeatLoop = Task.CompletedTask;
        try
        {
            var stopwatch = Stopwatch.StartNew();
            var handler = new AppInfoHandler(
                new TestConsole(),
                session,
                session.LicenseManager,
                _ =>
                {
                    var job = new AsyncJob<SteamApps.PICSTokensCallback>(client, client.GetNextJobID());
                    Task<SteamApps.PICSTokensCallback> task = job.ToTask();
                    AppInfoHandler.LimitJobTimeout(job, task);
                    jobTask = task;
                    heartbeatLoop = SendHeartbeatsAsync(job, task, stopHeartbeats.Token);
                    started.TrySetResult();
                    return task;
                });

            Task<AppInfo> call = handler.GetAppInfoAsync(ListedAppId, callerCts.Token);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Task.Delay(TimeSpan.FromSeconds(1));
            callerCts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(TimeSpan.FromSeconds(5)));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => jobTask!.WaitAsync(TimeSpan.FromSeconds(44)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(45), $"job ended after {stopwatch.Elapsed}");

            int followUp = await session.RequestAsync(() => Task.FromResult(1)).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, followUp);
            Assert.True(session.IsAuthenticated);
        }
        finally
        {
            stopHeartbeats.Cancel();
            await heartbeatLoop;
            SetJobTimeoutsEnabled(jobManager, false);
        }
    }

    // A run of the recently played games cannot know its games without this answer, so it ends with the reason, also
    // when Steam refuses the request.
    [Theory(Timeout = 90_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OwnedGamesRequestSteamNeverAnswers_ReturnsGameDetailsUnavailable(bool refused)
    {
        var neverAnswers = new TaskCompletionSource<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        // The run ends only once its Steam job has ended, which SteamKit2's own job timeout does in production.
        using var jobTimeout = new CancellationTokenSource(AppInfoHandler.MetadataRequestTimeout + TimeSpan.FromSeconds(2));
        using CancellationTokenRegistration jobEnd = jobTimeout.Token.Register(() => neverAnswers.TrySetCanceled());
        using var harness = new ManagerHarness(steamCatalog: true, requestOwnedGamesAsync: _ => refused
            ? Task.FromResult(PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(new CPlayer_GetOwnedGames_Response(), EResult.Fail))
            : neverAnswers.Task);
        harness.Session._steamId = new SteamID(76561198000000000UL);
        try
        {
            CommandRequest request = PrefillCatalogAndMissingAppTests.CreateRecentPrefillRequest(await harness.StatusAsync(), "[]");
            CommandResponse accepted = await InvokeAsync(harness.Commands, request);
            Assert.True(accepted.Success, accepted.Error);
            await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(60));

            LancachePrefill.Common.RunSnapshot operation = harness.Owner.GetOperation(request.Id)!;
            Assert.Equal("failed", operation.State);
            Assert.Equal("game-details-unavailable", operation.Reason);
        }
        finally
        {
            neverAnswers.TrySetCanceled();
        }
    }

    // Steam sends a count of 0 for an account without games.  Without a game and without that count it did not say which
    // games the account has.
    [Theory(Timeout = 60_000)]
    [InlineData(null, false, "failed", "game-details-unavailable")]
    [InlineData(5u, false, "failed", "game-details-unavailable")]
    [InlineData(0u, false, "completed", null)]
    [InlineData(1u, true, "completed", null)]
    public async Task OwnedGamesAnswerWithoutGames_EndsTheRunByItsCount(uint? count, bool listsAGameNotPlayedLately, string state, string? reason)
    {
        var body = new CPlayer_GetOwnedGames_Response();
        if (count != null)
        {
            body.game_count = count.Value;
        }
        if (listsAGameNotPlayedLately)
        {
            body.games.Add(new CPlayer_GetOwnedGames_Response.Game { appid = (int)ListedAppId });
        }
        using var harness = new ManagerHarness(steamCatalog: true,
            requestOwnedGamesAsync: _ => Task.FromResult(PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(body)));
        harness.Session._steamId = new SteamID(76561198000000000UL);

        CommandRequest request = PrefillCatalogAndMissingAppTests.CreateRecentPrefillRequest(await harness.StatusAsync(), "[]");
        CommandResponse accepted = await InvokeAsync(harness.Commands, request);
        Assert.True(accepted.Success, accepted.Error);
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(10));

        LancachePrefill.Common.RunSnapshot operation = harness.Owner.GetOperation(request.Id)!;
        Assert.Equal(state, operation.State);
        Assert.Equal(reason, operation.Reason);
    }

    [Fact(Timeout = 30_000)]
    public async Task OwnedGamesRequestCallerCancels_StaysCanceled()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        session._steamId = new SteamID(76561198000000000UL);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverAnswers = new TaskCompletionSource<SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new AppInfoHandler(
            new TestConsole(),
            session,
            session.LicenseManager,
            _ => Task.FromResult(CreateEmptyTokensCallback()),
            _ => new PicsCatalog(session).ProductsAsync([]),
            _ =>
            {
                started.TrySetResult();
                return neverAnswers.Task;
            });
        using var cancellation = new CancellationTokenSource();
        try
        {
            Task<List<CPlayer_GetOwnedGames_Response.Game>> call = handler.GetRecentlyPlayedGamesAsync(cancellation.Token);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(TimeSpan.FromSeconds(5)));
        }
        finally
        {
            neverAnswers.TrySetCanceled();
        }
    }

    private static uint[] CreateTenAppIds() =>
        new[] { ListedAppId, UnlistedAppId, 400u, 401u, 402u, 403u, 404u, 405u, 406u, 407u };

    internal static (SteamClient Client, object JobManager) CreateConnectedTimedClient()
    {
        var client = new SteamClient();
        SetConnected(client);
        object jobManager = typeof(SteamClient).GetField("jobManager", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        SetJobTimeoutsEnabled(jobManager, true);
        return (client, jobManager);
    }

    internal static void SetConnected(SteamClient client)
    {
        PropertyInfo connectedProperty = typeof(SteamClient).GetProperty(nameof(SteamClient.IsConnected))!;
        MethodInfo connectedSetter = connectedProperty.DeclaringType!.GetProperty(nameof(SteamClient.IsConnected))!.GetSetMethod(nonPublic: true)!;
        connectedSetter.Invoke(client, new object[] { true });
    }

    internal static void SetJobTimeoutsEnabled(object jobManager, bool enabled)
    {
        jobManager.GetType().GetMethod("SetTimeoutsEnabled", BindingFlags.Instance | BindingFlags.Public)!
            .Invoke(jobManager, new object[] { enabled });
    }

    internal static void PostCallback(SteamClient client, JobID jobId, CallbackMsg callback)
    {
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(callback, jobId);
        client.PostCallback(callback);
    }

    internal static async Task SendHeartbeatsAsync(AsyncJob job, Task jobTask, CancellationToken cancellationToken)
    {
        MethodInfo heartbeat = typeof(AsyncJob).GetMethod("Heartbeat", BindingFlags.Instance | BindingFlags.NonPublic)!;
        while (!jobTask.IsCompleted && !cancellationToken.IsCancellationRequested)
        {
            heartbeat.Invoke(job, null);
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal static SteamApps.PICSProductInfoCallback CreateEmptyProductCallback() =>
        CreateProductCallback(
            new Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo>(),
            new Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo>());

    internal static SteamApps.PICSProductInfoCallback CreateProductCallback(
        Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> apps,
        Dictionary<uint, SteamApps.PICSProductInfoCallback.PICSProductInfo> packages)
    {
        var callback = (SteamApps.PICSProductInfoCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamApps.PICSProductInfoCallback));
        typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.Apps))!
            .SetValue(callback, apps);
        typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.UnknownApps))!
            .SetValue(callback, new System.Collections.ObjectModel.ReadOnlyCollection<uint>(Array.Empty<uint>()));
        typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.Packages))!
            .SetValue(callback, packages);
        typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.UnknownPackages))!
            .SetValue(callback, new System.Collections.ObjectModel.ReadOnlyCollection<uint>(Array.Empty<uint>()));
        return callback;
    }

    internal static SteamApps.PICSTokensCallback CreateEmptyTokensCallback()
    {
        var tokens = (SteamApps.PICSTokensCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamApps.PICSTokensCallback));
        typeof(SteamApps.PICSTokensCallback).GetProperty(nameof(SteamApps.PICSTokensCallback.AppTokens))!
            .SetValue(tokens, new Dictionary<uint, ulong>());
        return tokens;
    }

    private static SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response> CreateOwnedGamesCallback() =>
        (SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(
            typeof(SteamUnifiedMessages.ServiceMethodResponse<CPlayer_GetOwnedGames_Response>));
}
