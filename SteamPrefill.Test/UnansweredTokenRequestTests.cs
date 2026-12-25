using System.Net;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class UnansweredTokenRequestTests
{
    // SteamKit ends a CDN-token job that Steam never answers after its 10 s job timeout, as a canceled task.  Every
    // chunk of the app then fails on its token while the cache would serve it, so the download has to end as a Steam
    // failure once two Steam token requests for the server fail in a row, instead of walking every chunk of the
    // queue, and its two retry passes, with no byte arriving until the manager fails the run as stalled.
    [Fact]
    public async Task TokenRequestsSteamNeverAnswers_EndTheDownloadAsASteamFailure()
    {
        const int limit = 2;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromException<(string, DateTime)>(new TaskCanceledException("A task was canceled.")));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");

        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(
            Enumerable.Repeat(default(QueuedRequest), limit * 20).ToList(),
            new DownloadArguments { MaxConcurrentRequests = limit }, appId: 1172470));

        Assert.True(failure != null,
            $"{limit * 20} chunks whose token Steam never answered ended the download with no failure, not a Steam failure");
        Assert.IsType<SteamConnectionException>(failure);
    }

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(1);

    // The cancel can also arrive while the request is being sent.
    [Theory(Timeout = 60_000)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task CanceledRequest_GivesItsPlaceToTheNextOneAndLeavesTheSessionSignedIn(bool canceledWhileSending, bool answerFails)
    {
        using var session = new Steam3Session(new TestConsole(), requestTimeout: Limit);
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using var cancellation = new CancellationTokenSource();
        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var lateAnswer = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> canceled = session.RequestAsync(() =>
        {
            if (canceledWhileSending) cancellation.Cancel();
            sent.TrySetResult();
            return lateAnswer.Task;
        }, cancellation.Token);
        await sent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(Limit / 2));

        var nextSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextAnswer = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> next = session.RequestAsync(() =>
        {
            nextSent.TrySetResult();
            return nextAnswer.Task;
        });
        await nextSent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (answerFails) lateAnswer.TrySetException(new AsyncJobFailedException());
        else lateAnswer.TrySetResult(1);
        nextAnswer.TrySetResult(2);
        Assert.Equal(2, await next.WaitAsync(TimeSpan.FromSeconds(5)));

        await Task.Delay(Limit * 1.5);
        Assert.True(session.IsAuthenticated && !session.RequestsUnavailable.IsCompleted, "a request nobody waited for any more ended the sign-in");
    }

    // A caller's own limit is no cancel: the request keeps its place, and a Steam that stays silent still ends the session.
    [Fact(Timeout = 60_000)]
    public async Task RequestNobodyCanceled_KeepsItsPlaceAndStillEndsTheSession()
    {
        using var session = new Steam3Session(new TestConsole(), requestTimeout: Limit);
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var answer = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        await Assert.ThrowsAsync<TimeoutException>(() => session.SendTimedAsync(() => answer.Task, Limit / 20, CancellationToken.None));

        bool nextSent = false;
        Task<int> next = session.RequestAsync(() =>
        {
            Volatile.Write(ref nextSent, true);
            return Task.FromResult(2);
        });
        await session.RequestsUnavailable.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(session.IsAuthenticated);
        Assert.False(Volatile.Read(ref nextSent), "the next request was sent while Steam still worked on the one before it");
        answer.TrySetResult(1);
        await next.WaitAsync(TimeSpan.FromSeconds(5));
    }

    // The run asks for the app of others that lends a depot while it holds the game.
    [Fact(Timeout = 60_000)]
    public async Task CanceledRunWithAnUnansweredRequest_EndsAtOnceAndTheSameGameStartsAgain()
    {
        const uint game = 100_010;
        const uint toolOfOthers = 600_000;
        using var harness = new ConcurrentPrefillTests.ManagerHarness(steamCatalog: true,
            manifestDownload: _ => Task.FromResult(ConcurrentPrefillTests.OneChunkManifest()));
        DaemonReliabilityTests.PrivateField(harness.Session, "_requestTimeout").SetValue(harness.Session, Limit);
        KeyValue details = UnknownAppValuesTests.BuildGameKeyValues("Game", game + 1, osList: "windows", language: "english");
        details["depots"].Children.Add(new KeyValue($"{toolOfOthers + 1}")
        {
            Children =
            {
                new KeyValue("depotfromapp", $"{toolOfOthers}"),
                new KeyValue("dlcappid", $"{game}"),
                new KeyValue("manifests") { Children = { new KeyValue("public") { Children = { new KeyValue("gid", "88") } } } }
            }
        });
        harness.Pics!.AddApp(game, details);
        harness.Pics.AddGame(toolOfOthers);
        harness.Session.LicenseManager._userLicenses.OwnedAppIds.Remove(toolOfOthers);
        harness.Pics.HoldWhenRequested(toolOfOthers);
        StatusData status = await harness.StatusAsync();
        CommandRequest first = harness.PrefillRequest(status, game);
        Assert.True((await ConcurrentPrefillTests.InvokeAsync(harness.Commands, first)).Success);
        await harness.Pics.Held.Task.WaitAsync(TimeSpan.FromSeconds(10));

        await ConcurrentPrefillTests.InvokeAsync(harness.Commands, new CommandRequest
        {
            Type = "cancel-prefill",
            Parameters = new() { ["operationId"] = first.Id, ["daemonInstanceId"] = status.DaemonInstanceId! }
        });
        await Record.ExceptionAsync(() => harness.Owner.WaitAsync().WaitAsync(Limit / 2));
        Assert.True(harness.Owner.GetActiveOperations().Count == 0, "the canceled run still waits for the answer from Steam");
        await Task.Delay(Limit * 1.5);
        Assert.True(harness.Session.IsAuthenticated, "the canceled run's request ended the sign-in");

        harness.Pics.HoldWhenRequested(0);
        PrefillPage again = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, game);

        PrefillItem item = Assert.Single(again.Items);
        Assert.True(item.Result == "completed", $"the same game started again ended as {item.Result} ({item.Reason})");
    }
}
