using System.Reflection;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class ManifestRequestCodeFailureTests
{
    // SteamKit ends a manifest-code job that Steam never answers after its 10 s job timeout, as a canceled task, so
    // the 15 s bound never fires.  The session stopped answering, which no retry or other depot fixes: each depot
    // waited three times and was skipped, and the run went on sending nothing until the manager called it stalled.
    [Fact]
    public async Task ManifestCodeSteamNeverAnswers_EndsTheReadAsASteamFailure()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()));
        pool.AvailableServerEndpoints.Push(CreateCdnServer("edge"));
        var codeRequests = 0;
        var handler = new ManifestHandler(console, pool, _ =>
            {
                Interlocked.Increment(ref codeRequests);
                return Task.FromCanceled<ulong>(new CancellationToken(true));
            },
            (_, _, _) => Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() }));
        var depot = CreateUncachedDepot();

        var failure = await Record.ExceptionAsync(() => handler.GetAllManifestsAsync(new List<DepotInfo> { depot }));

        Assert.True(failure is SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable },
            $"an unanswered manifest code did not end the read as a Steam failure: {failure}");
        Assert.Equal(1, codeRequests);
    }

    // A status check reads manifests with its own command's token, which a lost sign-in does not cancel.  The code
    // request waits its turn on the session's one-at-a-time chain, and losing the sign-in ends that wait.  That is a
    // lost sign-in, not a slow depot: retrying it three times and skipping the depot reported the app as partly
    // unavailable instead of asking the person to sign in again.
    [Fact]
    public async Task SignInLostWhileTheManifestCodeWaitsItsTurn_EndsTheReadAsALostSignIn()
    {
        var console = new TestConsole();
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()));
        pool.AvailableServerEndpoints.Push(CreateCdnServer("edge"));
        var handler = new ManifestHandler(console, pool, session);
        var ahead = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var depot = CreateUncachedDepot();
        try
        {
            var aheadRequest = session.RequestAsync(() => ahead.Task);
            using var statusCommand = new CancellationTokenSource();
            var read = handler.GetAllManifestsAsync(new List<DepotInfo> { depot }, statusCommand.Token);
            typeof(Steam3Session).GetMethod("InvalidateAuthentication", BindingFlags.Instance | BindingFlags.NonPublic)!
                .Invoke(session, new object?[] { null });

            // The bound only turns a read that never ends into a failure instead of a hung test.
            var failure = await Record.ExceptionAsync(() => read.WaitAsync(TimeSpan.FromSeconds(30)));

            Assert.True(failure is SteamConnectionException { Failure: SteamFailure.AuthLost },
                $"a sign-in lost while the manifest code waited did not end the read as a lost sign-in: {failure}");
            ahead.TrySetResult(1);
            await aheadRequest.WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            ahead.TrySetResult(1);
            File.Delete(depot.ManifestFileName);
        }
    }

    [Fact(Timeout = 60_000)]
    public async Task ManifestCodeQueuedBehindSlowRequest_Succeeds()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(console, requestTimeout: TimeSpan.FromSeconds(90));
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()));
        pool.AvailableServerEndpoints.Push(CreateCdnServer("edge"));
        var handler = new ManifestHandler(
            console,
            pool,
            _ => session.SendTimedAsync(() => Task.FromResult(42UL), TimeSpan.FromSeconds(15), session.AuthLostToken),
            (_, _, _) => Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() }));
        DepotInfo depot = CreateUncachedDepot();
        try
        {
            Task<int> ahead = session.RequestAsync(async () =>
            {
                await Task.Delay(TimeSpan.FromSeconds(20));
                return 0;
            });

            (List<Manifest> manifests, List<DepotInfo> skipped) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });

            Assert.Single(manifests);
            Assert.Empty(skipped);
            await ahead;
        }
        finally
        {
            File.Delete(depot.ManifestFileName);
        }
    }

    [Fact(Timeout = 60_000)]
    public async Task ManifestCodeUnansweredOnQueue_EndsAsSteamFailureAfterOneTry()
    {
        var console = new TestConsole();
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()));
        pool.AvailableServerEndpoints.Push(CreateCdnServer("edge"));
        int codeRequests = 0;
        var neverAnswers = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new ManifestHandler(
            console,
            pool,
            _ =>
            {
                Interlocked.Increment(ref codeRequests);
                return session.SendTimedAsync(() => neverAnswers.Task, TimeSpan.FromSeconds(15), session.AuthLostToken);
            },
            (_, _, _) => Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() }));
        DepotInfo depot = CreateUncachedDepot();
        try
        {
            Exception? failure = await Record.ExceptionAsync(() => handler.GetAllManifestsAsync(new List<DepotInfo> { depot }));

            Assert.True(failure is SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable },
                $"an unanswered manifest code did not end the read as a Steam failure: {failure}");
            Assert.Equal(1, codeRequests);
        }
        finally
        {
            neverAnswers.TrySetCanceled();
            File.Delete(depot.ManifestFileName);
        }
    }

    [Fact(Timeout = 90_000)]
    public async Task ServerListQueuedBehindSlowRequest_Succeeds()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(console, requestTimeout: TimeSpan.FromSeconds(90));
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        Server[] servers = Enumerable.Range(0, 5).Select(index => CreateCdnServer($"edge-{index}")).ToArray();
        var pool = new CdnPool(console, () => session.SendTimedAsync(() => Task.FromResult(servers), TimeSpan.FromSeconds(15), session.AuthLostToken));

        Task<int> ahead = session.RequestAsync(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(62));
            return 0;
        });

        await pool.PopulateAvailableServersAsync();

        Assert.Equal(5, pool.AvailableServerEndpoints.Count);
        await ahead;
    }
}
