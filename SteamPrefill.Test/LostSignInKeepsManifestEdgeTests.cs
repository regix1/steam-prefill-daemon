using System.Net;
using System.Reflection;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class LostSignInKeepsManifestEdgeTests
{
    public enum SignInLost
    {
        BeforeTheCodeRequest,
        DuringTheCodeRequest,
        DuringTheEdgeRequest
    }

    // A status check reads manifests with the token of its own command, which a lost Steam sign-in does not cancel:
    // only the prefill runs are canceled then.  Losing the sign-in ends the wait on the edge, and that says nothing
    // about the edge, so no edge may leave the shared pool for it, whenever the loss lands between the steps.
    [Theory]
    [InlineData(SignInLost.BeforeTheCodeRequest)]
    [InlineData(SignInLost.DuringTheCodeRequest)]
    [InlineData(SignInLost.DuringTheEdgeRequest)]
    public async Task SignInLostDuringAStatusManifestRead_KeepsEveryEdgeInThePool(SignInLost order)
    {
        var console = new TestConsole();
        using var session = new Steam3Session(console);
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var edgeAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var edgeAnswer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var edge = new CdnAuthorizationTests.CallbackHandler(_ =>
        {
            edgeAsked.TrySetResult();
            return edgeAnswer.Task;
        });
        using var cdnClient = new Client(new SteamClient(SteamConfiguration.Create(configuration => configuration.WithHttpClientFactory(_ => new HttpClient(edge)))));
        typeof(Steam3Session).GetField(nameof(Steam3Session.CdnClient))!.SetValue(session, cdnClient);
        var edges = Enumerable.Range(0, 6).Select(i => (Server)new DnsEndPoint($"edge-{i}", 80)).ToList();
        var pool = new CdnPool(console, () => Task.FromResult(edges.ToArray()));
        foreach (var server in edges)
            pool.AvailableServerEndpoints.Push(server);
        var handler = new ManifestHandler(console, pool, session);
        var codeAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var codeAnswer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (order != SignInLost.DuringTheCodeRequest)
            codeAnswer.TrySetResult();
        // The manifest code is an account request on the session's chain, as in production; only Steam's answer is
        // stood in for.
        Func<DepotInfo, Task<ulong>> requestManifestCode = _ => session.RequestAsync(async () =>
        {
            codeAsked.TrySetResult();
            await codeAnswer.Task;
            return 1UL;
        }, session.AuthLostToken);
        PrivateField(handler, "_requestManifestCodeAsync").SetValue(handler, requestManifestCode);
        void LoseSignIn() => typeof(Steam3Session)
            .GetMethod("InvalidateAuthentication", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(session, new object?[] { null });
        var depot = CreateUncachedDepot();
        using var statusCommand = new CancellationTokenSource();
        try
        {
            if (order == SignInLost.BeforeTheCodeRequest)
                LoseSignIn();
            var read = handler.GetAllManifestsAsync(new List<DepotInfo> { depot }, statusCommand.Token);
            if (order == SignInLost.DuringTheCodeRequest)
            {
                await codeAsked.Task.WaitAsync(TimeSpan.FromSeconds(10));
                LoseSignIn();
                codeAnswer.TrySetResult();
            }
            if (order == SignInLost.DuringTheEdgeRequest)
            {
                await edgeAsked.Task.WaitAsync(TimeSpan.FromSeconds(10));
                LoseSignIn();
            }

            // The bound only turns a read that never ends into a failure instead of a hung test.
            await Record.ExceptionAsync(() => read.WaitAsync(TimeSpan.FromMinutes(1)));

            var available = pool.AvailableServerEndpoints.Select(server => server.Host).ToHashSet(StringComparer.Ordinal);
            var dropped = edges.Select(server => server.Host).Where(host => !available.Contains(host)).ToList();
            Assert.True(dropped.Count == 0,
                $"a sign-in lost {order} dropped {string.Join(", ", dropped)} from the pool, though no edge failed");
        }
        finally
        {
            codeAnswer.TrySetResult();
            edgeAnswer.TrySetCanceled();
            File.Delete(depot.ManifestFileName);
        }
    }
}
