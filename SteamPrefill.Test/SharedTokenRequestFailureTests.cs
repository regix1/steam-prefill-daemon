using System.Net;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

public sealed class SharedTokenRequestFailureTests
{
    // A run's workers are sized from the process ceiling, so up to the ceiling's chunks wait on the one token
    // request a depot shares.  The stored token is in its last minute, so every chunk joins one refresh, and Steam
    // leaves that refresh unanswered: SteamKit ends it after 10 s as a canceled task.  That is one failed Steam
    // token request on the server rather than two in a row, so the download goes on with the next refresh, which
    // Steam answers.
    [Fact(Timeout = 60_000)]
    public async Task OneTokenRefreshSteamLeavesUnanswered_DoesNotEndTheDownload()
    {
        const int limit = 2;
        const int ceiling = 16;
        var now = DateTimeOffset.UtcNow;
        var clock = new CacheStatusClock(now);
        // The pool reads the clock once when the first token is stored and once for every chunk that finds it
        // stored, which is how the test knows that every worker waits on the refresh.
        var reads = 0;
        var everyChunkJoinedTheRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var everyChunkAskedAgain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        clock.Read = () =>
        {
            var read = Interlocked.Increment(ref reads);
            if (read == 1 + ceiling) everyChunkJoinedTheRefresh.TrySetResult();
            if (read == 1 + 2 * ceiling) everyChunkAskedAgain.TrySetResult();
        };
        var refresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextRefresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenRequests = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Interlocked.Increment(ref tokenRequests) switch
            {
                1 => Task.FromResult(("authkey=ending", now.UtcDateTime.AddSeconds(30))),
                2 => refresh.Task,
                _ => nextRefresh.Task
            }, clock);
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        // The download runs on its own flow, so it sees its own PrefillRun.Current.
        var download = Task.Run(async () =>
        {
            var options = new RunOptions { AppIds = ["1172470"], MaxConcurrency = limit };
            var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
            PrefillRun.Current.Value = run;
            return await handler.DownloadQueuedChunksAsync(
                Enumerable.Repeat(default(QueuedRequest), ceiling * 4).ToList(), run.Arguments, appId: 1172470);
        });
        Exception? failure;
        try
        {
            await everyChunkJoinedTheRefresh.Task.WaitAsync(TimeSpan.FromSeconds(10));
            refresh.TrySetException(new TaskCanceledException("A task was canceled."));
            await Task.WhenAny(download, everyChunkAskedAgain.Task).WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            nextRefresh.TrySetResult(("authkey=fresh", now.UtcDateTime.AddHours(1)));
            failure = await Record.ExceptionAsync(() => download.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        Assert.True(failure == null,
            $"one token refresh Steam left unanswered, waited on by {ceiling} chunks of a run whose limit is {limit}, "
            + $"ended the download: {failure?.GetType().Name}: {failure?.Message}");
        Assert.True(await download, "the download should finish once Steam answers the next refresh");
    }
}
