using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models.Exceptions;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class LicenseManagerTests
{
    private const uint FreeWeekendPackageId = 1594686;
    private const uint FreeWeekendAppId = 2694490;
    private const uint FreeWeekendDepotId = 2694491;
    private const long PastExpirySeconds = 1780344000; // 2026-06-01T20:00:00Z
    private static readonly DateTime LicenseAfterExpiryUtc = new(2026, 12, 15, 0, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime LicenseDuringFreeWeekendUtc = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime LicenseAtExpiryUtc = DateTimeOffset.FromUnixTimeSeconds(PastExpirySeconds).UtcDateTime;

    [Fact]
    public async Task ActiveLicenseNewerThanExpiredFreeWeekend_StaysInOwnedApps()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, true, PastExpirySeconds));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        SteamApps.LicenseListCallback.License[] licenses = { CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0) };

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.True(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.Contains(FreeWeekendAppId, manager.AllOwnedAppIds);
    }

    [Fact]
    public async Task ExpiredFlaggedLicense_StaysDropped()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, false, null));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        SteamApps.LicenseListCallback.License[] licenses = { CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, ELicenseFlags.Expired) };

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.False(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.Empty(manager.AllOwnedAppIds);
    }

    [Fact]
    public async Task ActiveFreeWeekend_StaysInOwnedApps()
    {
        long futureExpirySeconds = DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds();
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, true, futureExpirySeconds));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        SteamApps.LicenseListCallback.License[] licenses = { CreateLicense(FreeWeekendPackageId, DateTime.UtcNow.AddHours(-1), 0) };

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.True(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.Contains(FreeWeekendAppId, manager.AllOwnedAppIds);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LicenseAtOrBeforeEndedFreeWeekend_StaysDroppedWithoutExpiredFlag(bool atExactExpiry)
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, true, PastExpirySeconds));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        DateTime timeCreated = atExactExpiry ? LicenseAtExpiryUtc : LicenseDuringFreeWeekendUtc;
        SteamApps.LicenseListCallback.License[] licenses = { CreateLicense(FreeWeekendPackageId, timeCreated, 0) };

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.False(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.Empty(manager.AllOwnedAppIds);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MultipleLicensesForPackage_NewestDateDecides(bool newerFirst)
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, true, PastExpirySeconds));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        SteamApps.LicenseListCallback.License older = CreateLicense(FreeWeekendPackageId, LicenseDuringFreeWeekendUtc, 0);
        SteamApps.LicenseListCallback.License newer = CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0);
        SteamApps.LicenseListCallback.License[] licenses = newerFirst ? new[] { newer, older } : new[] { older, newer };

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.True(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.Equal(LicenseAfterExpiryUtc, manager.GetPurchaseDateForApp(FreeWeekendAppId));
    }

    [Fact]
    public async Task IncompletePackageAnswerOnFirstLoad_ThrowsAndLeavesOwnedAppsEmpty()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session) { Complete = false };
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, false, null));
        var manager = new LicenseManager(session, catalog.ProductsAsync);
        SteamApps.LicenseListCallback.License[] licenses = { CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0) };

        SteamConnectionException error = await Assert.ThrowsAsync<SteamConnectionException>(() => manager.LoadPackageInfo(licenses, () => true));

        Assert.Equal(SteamFailure.GameDetailsUnavailable, error.Failure);
        Assert.Empty(manager.AllOwnedAppIds);
    }

    [Fact]
    public async Task IncompletePackageAnswerOnLaterLoad_ThrowsAndKeepsPreviousOwnedApps()
    {
        const uint otherPackageId = 2000001;
        const uint otherAppId = 2000002;
        const uint otherDepotId = 2000003;
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, false, null));
        catalog.AddPackage(otherPackageId, CreatePackageKeyValues(otherPackageId, otherAppId, otherDepotId, false, null));
        var manager = new LicenseManager(session, catalog.ProductsAsync);

        await manager.LoadPackageInfo(new[] { CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0) }, () => true);
        Assert.Equal(new[] { FreeWeekendAppId }, manager.AllOwnedAppIds);

        catalog.Complete = false;
        SteamConnectionException error = await Assert.ThrowsAsync<SteamConnectionException>(
            () => manager.LoadPackageInfo(new[] { CreateLicense(otherPackageId, LicenseAfterExpiryUtc, 0) }, () => true));

        Assert.Equal(SteamFailure.GameDetailsUnavailable, error.Failure);
        Assert.Equal(new[] { FreeWeekendAppId }, manager.AllOwnedAppIds);
        Assert.True(manager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.False(manager.AccountHasAppAccess(otherAppId));
    }

    [Fact(Timeout = 60_000)]
    public async Task PackageJobAnsweringAfterTenSeconds_Succeeds()
    {
        (SteamClient client, object jobManager) = AppSteamLeavesOutTests.CreateConnectedTimedClient();
        try
        {
            var job = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(client, client.GetNextJobID(), _ => true);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> task = job.ToTask();
            AppInfoHandler.LimitJobTimeout(job, task);

            await Task.Delay(TimeSpan.FromSeconds(12));
            AppSteamLeavesOutTests.PostCallback(client, job.JobID, AppSteamLeavesOutTests.CreateEmptyProductCallback());

            AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet result = await task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(result.Complete);
        }
        finally
        {
            AppSteamLeavesOutTests.SetJobTimeoutsEnabled(jobManager, false);
        }
    }

    [Fact(Timeout = 90_000)]
    public async Task PackageJobSilentOrHeartbeating_EndsBeforeSessionTimer()
    {
        (SteamClient silentClient, object silentManager) = AppSteamLeavesOutTests.CreateConnectedTimedClient();
        (SteamClient heartbeatClient, object heartbeatManager) = AppSteamLeavesOutTests.CreateConnectedTimedClient();
        using var stopHeartbeats = new CancellationTokenSource();
        Task heartbeatLoop = Task.CompletedTask;
        try
        {
            var stopwatch = Stopwatch.StartNew();

            var silentJob = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(silentClient, silentClient.GetNextJobID(), _ => false);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> silentTask = silentJob.ToTask();
            AppInfoHandler.LimitJobTimeout(silentJob, silentTask);

            var heartbeatJob = new AsyncJobMultiple<SteamApps.PICSProductInfoCallback>(heartbeatClient, heartbeatClient.GetNextJobID(), _ => false);
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> heartbeatTask = heartbeatJob.ToTask();
            AppInfoHandler.LimitJobTimeout(heartbeatJob, heartbeatTask);

            await Task.Delay(TimeSpan.FromSeconds(1));
            AppSteamLeavesOutTests.PostCallback(heartbeatClient, heartbeatJob.JobID, AppSteamLeavesOutTests.CreateEmptyProductCallback());
            heartbeatLoop = AppSteamLeavesOutTests.SendHeartbeatsAsync(heartbeatJob, heartbeatTask, stopHeartbeats.Token);

            Task<Exception?> silentFailure = Record.ExceptionAsync(() => silentTask.WaitAsync(TimeSpan.FromSeconds(44)));
            Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet> heartbeatWait = heartbeatTask.WaitAsync(TimeSpan.FromSeconds(44));

            await Task.WhenAll(silentFailure, heartbeatWait);
            Assert.IsAssignableFrom<OperationCanceledException>(await silentFailure);
            Assert.False((await heartbeatWait).Complete);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(45), $"package jobs ended after {stopwatch.Elapsed}");
        }
        finally
        {
            stopHeartbeats.Cancel();
            await heartbeatLoop;
            AppSteamLeavesOutTests.SetJobTimeoutsEnabled(silentManager, false);
            AppSteamLeavesOutTests.SetJobTimeoutsEnabled(heartbeatManager, false);
        }
    }

    [Fact(Timeout = 30_000)]
    public async Task WaitForLicenseCallback_PackageAnswerAfterLimit_Succeeds()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, false, null));
        DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
            session.LicenseManager,
            new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(requests =>
            {
                started.TrySetResult();
                return release.Task;
            }));

        Task wait = session.WaitForLicenseCallback(TimeSpan.FromMilliseconds(300));
        InvokeLicenseListCallback(session, CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(TimeSpan.FromMilliseconds(600));
        Assert.False(wait.IsCompleted, "wait ended before the package answer arrived");

        release.TrySetResult(await catalog.ProductsAsync(new List<SteamApps.PICSRequest> { new(FreeWeekendPackageId) }));
        await wait.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(session.LicenseManager.AccountHasAppAccess(FreeWeekendAppId));
    }

    [Fact(Timeout = 30_000)]
    public async Task WaitForLicenseCallback_NoLicenseList_TimesOutAtLimit()
    {
        using Steam3Session session = CreateAuthenticatedSession();

        await Assert.ThrowsAsync<TimeoutException>(() => session.WaitForLicenseCallback(TimeSpan.FromMilliseconds(200)));
    }

    [Fact(Timeout = 30_000)]
    public async Task WaitForLicenseCallback_SessionLostDuringPackageWait_ThrowsAuthLost()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
            session.LicenseManager,
            new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(_ =>
            {
                started.TrySetResult();
                return release.Task;
            }));
        try
        {
            Task wait = session.WaitForLicenseCallback(TimeSpan.FromMilliseconds(200));
            InvokeLicenseListCallback(session, CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0));
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Task.Delay(TimeSpan.FromMilliseconds(350));

            session.Disconnect();

            SteamConnectionException error = await Assert.ThrowsAsync<SteamConnectionException>(() => wait.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.Equal(SteamFailure.AuthLost, error.Failure);
        }
        finally
        {
            release.TrySetCanceled();
        }
    }

    // The number of times Steam leaves the later list's package request unanswered before it answers.
    [Theory(Timeout = 30_000)]
    [InlineData(1, true)]
    [InlineData(3, false)]
    public async Task LaterLicenseListSteamDoesNotAnswer_IsAskedForAgain(int unanswered, bool ownsBoughtGame)
    {
        const uint boughtPackageId = 2000001;
        const uint boughtAppId = 2000002;
        using Steam3Session session = CreateAuthenticatedSession();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddPackage(FreeWeekendPackageId, CreatePackageKeyValues(FreeWeekendPackageId, FreeWeekendAppId, FreeWeekendDepotId, false, null));
        catalog.AddPackage(boughtPackageId, CreatePackageKeyValues(boughtPackageId, boughtAppId, 2000003, false, null));
        int laterRequests = 0;
        DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
            session.LicenseManager,
            new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(requests =>
                requests.Any(request => request.ID == boughtPackageId) && Interlocked.Increment(ref laterRequests) <= unanswered
                    ? Task.FromCanceled<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new CancellationToken(canceled: true))
                    : catalog.ProductsAsync(requests)));
        InvokeLicenseListCallback(session, CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0));
        await session.WaitForLicenseCallback(TimeSpan.FromSeconds(5));

        InvokeLicenseListCallback(session, CreateLicense(boughtPackageId, LicenseAfterExpiryUtc, 0));
        await Record.ExceptionAsync(() => ConcurrentPrefillTests.WaitUntilAsync(() => ownsBoughtGame
            ? session.LicenseManager.AccountHasAppAccess(boughtAppId)
            : Volatile.Read(ref laterRequests) == 3));

        Assert.True(session.LicenseManager.AccountHasAppAccess(boughtAppId) == ownsBoughtGame && laterRequests == (ownsBoughtGame ? 2 : 3),
            $"after {unanswered} unanswered requests the bought game is owned: {session.LicenseManager.AccountHasAppAccess(boughtAppId)}, requests sent: {laterRequests}");
        Assert.Equal(!ownsBoughtGame, session.LicenseManager.AccountHasAppAccess(FreeWeekendAppId));
        Assert.True(session.IsAuthenticated);
    }

    [Fact(Timeout = 30_000)]
    public async Task FirstLicenseListSteamDoesNotAnswer_EndsTheSignInAsAuthLost()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        int requests = 0;
        DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
            session.LicenseManager,
            new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(_ =>
            {
                Interlocked.Increment(ref requests);
                return Task.FromCanceled<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new CancellationToken(canceled: true));
            }));

        InvokeLicenseListCallback(session, CreateLicense(FreeWeekendPackageId, LicenseAfterExpiryUtc, 0));
        SteamConnectionException error = await Assert.ThrowsAsync<SteamConnectionException>(
            () => session.WaitForLicenseCallback(TimeSpan.FromSeconds(5)));

        Assert.Equal(SteamFailure.AuthLost, error.Failure);
        Assert.Equal(1, requests);
    }

    // Steam leaves the package out, or sends its entry without a text, and such an entry has no number as its name.
    [Theory(Timeout = 30_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PackageSteamLeavesOutOnce_IsAskedForAgainByItselfAndItsGameIsOwned(bool entryWithoutText)
    {
        const ulong accessToken = 77;
        using Steam3Session session = CreateAuthenticatedSession();
        ConcurrentPrefillTests.PicsCatalog catalog = CreateCatalogWithoutTheThirdPackage(session);
        if (entryWithoutText)
        {
            catalog.AddPackage(ThreePackages[2], new KeyValue());
        }
        var asked = new List<List<SteamApps.PICSRequest>>();
        var manager = new LicenseManager(session, async requests =>
        {
            asked.Add(requests);
            AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet answer = await catalog.ProductsAsync(requests);
            catalog.AddPackage(ThreePackages[2], CreatePackageKeyValues(ThreePackages[2], AppOf(ThreePackages[2]), 1, false, null));
            return answer;
        });
        SteamApps.LicenseListCallback.License[] licenses = CreateThreeLicenses();
        typeof(SteamApps.LicenseListCallback.License).GetProperty(nameof(SteamApps.LicenseListCallback.License.AccessToken))!.SetValue(licenses[2], accessToken);

        await manager.LoadPackageInfo(licenses, () => true);

        Assert.Equal(2, asked.Count);
        Assert.Equal(ThreePackages, asked[0].Select(request => request.ID));
        SteamApps.PICSRequest again = Assert.Single(asked[1]);
        Assert.Equal((ThreePackages[2], accessToken), (again.ID, again.AccessToken));
        Assert.Equal(ThreePackages.Select(AppOf), manager.AllOwnedAppIds.Order());
    }

    // Steam says both by name, so it answered for the package and a second question would get the same answer.
    [Theory(Timeout = 30_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PackageSteamDoesNotKnowOrWantsATokenFor_IsNotAskedForAgain(bool wantsToken)
    {
        using Steam3Session session = CreateAuthenticatedSession();
        ConcurrentPrefillTests.PicsCatalog catalog = CreateCatalogWithoutTheThirdPackage(session);
        if (wantsToken)
        {
            catalog.AddPackage(ThreePackages[2], new KeyValue());
        }
        int asked = 0;
        var manager = new LicenseManager(session, async requests =>
        {
            asked++;
            AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet answer = await catalog.ProductsAsync(requests);
            SteamApps.PICSProductInfoCallback callback = answer.Results!.Single();
            if (wantsToken)
            {
                typeof(SteamApps.PICSProductInfoCallback.PICSProductInfo).GetProperty(nameof(SteamApps.PICSProductInfoCallback.PICSProductInfo.MissingToken))!
                    .SetValue(callback.Packages[ThreePackages[2]], true);
            }
            else
            {
                typeof(SteamApps.PICSProductInfoCallback).GetProperty(nameof(SteamApps.PICSProductInfoCallback.UnknownPackages))!
                    .SetValue(callback, new ReadOnlyCollection<uint>(new[] { ThreePackages[2] }));
            }
            return answer;
        });

        await manager.LoadPackageInfo(CreateThreeLicenses(), () => true);

        Assert.Equal(1, asked);
        Assert.Equal(ThreePackages.Take(2).Select(AppOf), manager.AllOwnedAppIds.Order());
    }

    [Fact(Timeout = 30_000)]
    public async Task SignInLostWhileTheMissingPackageIsAskedFor_EndsTheLoad()
    {
        using Steam3Session session = CreateAuthenticatedSession();
        ConcurrentPrefillTests.PicsCatalog catalog = CreateCatalogWithoutTheThirdPackage(session);
        var askedAgain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>();
        var manager = new LicenseManager(session, requests =>
        {
            if (requests.Count == ThreePackages.Length)
            {
                return catalog.ProductsAsync(requests);
            }
            askedAgain.TrySetResult();
            return never.Task;
        });

        Task load = manager.LoadPackageInfo(CreateThreeLicenses(), () => true);
        await askedAgain.Task.WaitAsync(TimeSpan.FromSeconds(5));
        session.Disconnect();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => load.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Empty(manager.AllOwnedAppIds);
    }

    // A newer license list replaces the dates while the run loads the details of the games it found by them.
    [Fact(Timeout = 60_000)]
    public async Task GameWithoutAPurchaseDate_IsStillPrefilled()
    {
        const uint game = 100_010;
        using var harness = new ConcurrentPrefillTests.ManagerHarness(steamCatalog: true,
            manifestDownload: _ => Task.FromResult(ConcurrentPrefillTests.OneChunkManifest()));
        harness.Pics!.AddGame(game);
        FieldInfo purchaseTimes = DaemonReliabilityTests.PrivateField(harness.Session.LicenseManager, "_appPurchaseTimeLookup");
        purchaseTimes.SetValue(harness.Session.LicenseManager, new Dictionary<uint, DateTime> { [game] = DateTime.UtcNow });
        harness.Pics.HoldWhenRequested(game);
        CommandRequest request = harness.PrefillRequest(await harness.StatusAsync(), game);
        request.Parameters!.Remove("appIds");
        request.Parameters["recently_purchased"] = "true";

        CommandResponse accepted = await ConcurrentPrefillTests.InvokeAsync(harness.Commands, request);
        Assert.True(accepted.Success, accepted.Error);
        await harness.Pics.Held.Task.WaitAsync(TimeSpan.FromSeconds(10));
        purchaseTimes.SetValue(harness.Session.LicenseManager, new Dictionary<uint, DateTime>());
        harness.Pics.Release.TrySetResult();
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(20));

        RunSnapshot run = harness.Owner.GetOperation(request.Id)!;
        Assert.True(run is { State: "completed", CompletedApps: 1 },
            $"game {game} has no purchase date any more, and the run ended as {run.State} ({run.Reason}) with {run.CompletedApps} completed games");
    }

    internal static readonly uint[] ThreePackages = [2_100_001, 2_100_011, 2_100_021];

    internal static uint AppOf(uint packageId) => packageId + 1;

    internal static SteamApps.LicenseListCallback.License[] CreateThreeLicenses() =>
        ThreePackages.Select(package => CreateLicense(package, LicenseAfterExpiryUtc, 0)).ToArray();

    internal static ConcurrentPrefillTests.PicsCatalog CreateCatalogWithoutTheThirdPackage(Steam3Session session)
    {
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        foreach (uint package in ThreePackages.Take(2))
        {
            catalog.AddPackage(package, CreatePackageKeyValues(package, AppOf(package), package + 2, false, null));
        }
        return catalog;
    }

    internal static void InvokeLicenseListCallback(Steam3Session session, params SteamApps.LicenseListCallback.License[] licenses)
    {
        var callback = (SteamApps.LicenseListCallback)RuntimeHelpers.GetUninitializedObject(typeof(SteamApps.LicenseListCallback));
        typeof(SteamApps.LicenseListCallback).GetProperty(nameof(SteamApps.LicenseListCallback.Result))!.SetValue(callback, EResult.OK);
        typeof(SteamApps.LicenseListCallback).GetProperty(nameof(SteamApps.LicenseListCallback.LicenseList))!
            .SetValue(callback, new ReadOnlyCollection<SteamApps.LicenseListCallback.License>(licenses));
        typeof(Steam3Session).GetMethod("LicenseListCallback", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(session, new object[] { callback });
    }

    internal static Steam3Session CreateAuthenticatedSession()
    {
        var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        return session;
    }

    internal static SteamApps.LicenseListCallback.License CreateLicense(uint packageId, DateTime timeCreated, ELicenseFlags flags)
    {
        var license = (SteamApps.LicenseListCallback.License)RuntimeHelpers.GetUninitializedObject(typeof(SteamApps.LicenseListCallback.License));
        typeof(SteamApps.LicenseListCallback.License).GetProperty(nameof(SteamApps.LicenseListCallback.License.PackageID))!.SetValue(license, packageId);
        typeof(SteamApps.LicenseListCallback.License).GetProperty(nameof(SteamApps.LicenseListCallback.License.TimeCreated))!.SetValue(license, timeCreated);
        typeof(SteamApps.LicenseListCallback.License).GetProperty(nameof(SteamApps.LicenseListCallback.License.LicenseFlags))!.SetValue(license, flags);
        typeof(SteamApps.LicenseListCallback.License).GetProperty(nameof(SteamApps.LicenseListCallback.License.AccessToken))!.SetValue(license, 0UL);
        return license;
    }

    internal static KeyValue CreatePackageKeyValues(uint packageId, uint appId, uint depotId, bool isFreeWeekend, long? expirySeconds)
    {
        var extended = new KeyValue("extended");
        if (isFreeWeekend)
        {
            extended.Children.Add(new KeyValue("freeweekend", "1"));
        }
        if (expirySeconds.HasValue)
        {
            extended.Children.Add(new KeyValue("expirytime", expirySeconds.Value.ToString(CultureInfo.InvariantCulture)));
        }

        return new KeyValue(packageId.ToString(CultureInfo.InvariantCulture))
        {
            Children =
            {
                new KeyValue("appids") { Children = { new KeyValue("0", appId.ToString(CultureInfo.InvariantCulture)) } },
                new KeyValue("depotids") { Children = { new KeyValue("0", depotId.ToString(CultureInfo.InvariantCulture)) } },
                extended
            }
        };
    }
}
