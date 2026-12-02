using System.Net;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

public sealed class TokenRefreshGiveUpTests
{
    private const uint AppId = 1172470;

    // In a small pass, one shared CDN-token refresh that Steam leaves unanswered (because the stored token entered its
    // last minute or the edge answered 403) is one failed Steam request, so the download must finish once Steam answers
    // the next refresh.  In a larger pass whose chunks get 403 on every refresh while the stored token still reads
    // valid before each chunk, two consecutive unanswered refreshes in a row must end the download as a Steam failure
    // instead of reading the stale stored token on later chunks to reset the failure count.
    [Fact(Timeout = 60_000)]
    public async Task OneUnansweredRefreshContinuesOnASmallPass_AndTwoInARowEndALargePassAsASteamFailure()
    {
        var problems = new List<string>();
        var lastMinuteProblem = await RunSmallPassAfterLastMinuteExpiryAsync();
        if (lastMinuteProblem != null)
        {
            problems.Add(lastMinuteProblem);
        }

        var forbiddenProblem = await RunSmallPassAfterForbiddenChunkAsync();
        if (forbiddenProblem != null)
        {
            problems.Add(forbiddenProblem);
        }

        var largePassProblem = await RunLargePassWithRepeatedUnansweredRefreshesAsync();
        if (largePassProblem != null)
        {
            problems.Add(largePassProblem);
        }

        Assert.True(problems.Count == 0,
            "CDN-token refresh give-up counted chunks instead of consecutive Steam token requests:\n"
            + string.Join("\n", problems));
    }

    private static async Task<string?> RunSmallPassAfterLastMinuteExpiryAsync()
    {
        const int limit = 2;
        const int ceiling = 16;
        var now = DateTimeOffset.UtcNow;
        var clock = new CacheStatusClock(now);
        var reads = 0;
        var allJoinedRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        clock.Read = () =>
        {
            if (Interlocked.Increment(ref reads) == 1 + ceiling)
            {
                allJoinedRefresh.TrySetResult();
            }
        };
        var firstRefresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextRefresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenRequests = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Interlocked.Increment(ref tokenRequests) switch
            {
                1 => Task.FromResult(("authkey=ending", now.UtcDateTime.AddSeconds(30))),
                2 => firstRefresh.Task,
                _ => nextRefresh.Task
            }, clock);
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        var download = RunDownloadAsync(handler, budget, limit, ceiling);
        Exception? failure;
        bool? completed = null;
        try
        {
            await allJoinedRefresh.Task.WaitAsync(TimeSpan.FromSeconds(10));
            nextRefresh.TrySetResult(("authkey=fresh", now.UtcDateTime.AddHours(1)));
            firstRefresh.TrySetException(new TaskCanceledException("A task was canceled."));
        }
        finally
        {
            nextRefresh.TrySetResult(("authkey=fresh", now.UtcDateTime.AddHours(1)));
            firstRefresh.TrySetCanceled();
            failure = await Record.ExceptionAsync(async () => completed = await download.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        if (failure == null && completed == true)
        {
            return null;
        }

        return $"small pass ({ceiling} chunks, last-minute token expiry, 1 unanswered refresh then fresh token): "
            + (failure == null ? $"returned {completed}" : $"threw {failure.GetType().Name}: {failure.Message}");
    }

    private static async Task<string?> RunSmallPassAfterForbiddenChunkAsync()
    {
        const int ceiling = 16;
        var now = DateTimeOffset.UtcNow;
        var firstRefresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextRefresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenRequests = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Interlocked.Increment(ref tokenRequests) switch
            {
                1 => Task.FromResult(("authkey=refused", now.UtcDateTime.AddHours(1))),
                2 => firstRefresh.Task,
                _ => nextRefresh.Task
            });
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        var forbiddenCount = 0;
        var firstBatchRefused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(request =>
        {
            if (request.RequestUri!.Query.Contains("authkey=fresh", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) });
            }
            if (Interlocked.Increment(ref forbiddenCount) == ceiling)
            {
                firstBatchRefused.TrySetResult();
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        }), "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        var download = RunDownloadAsync(handler, budget, ceiling, ceiling);
        Exception? failure;
        bool? completed = null;
        try
        {
            await firstBatchRefused.Task.WaitAsync(TimeSpan.FromSeconds(10));
            nextRefresh.TrySetResult(("authkey=fresh", now.UtcDateTime.AddHours(1)));
            firstRefresh.TrySetException(new TaskCanceledException("A task was canceled."));
        }
        finally
        {
            nextRefresh.TrySetResult(("authkey=fresh", now.UtcDateTime.AddHours(1)));
            firstRefresh.TrySetCanceled();
            failure = await Record.ExceptionAsync(async () => completed = await download.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        if (failure == null && completed == true)
        {
            return null;
        }

        return $"small pass ({ceiling} chunks, 403 on initial token, 1 unanswered refresh then fresh token): "
            + (failure == null ? $"returned {completed}" : $"threw {failure.GetType().Name}: {failure.Message}");
    }

    private static async Task<string?> RunLargePassWithRepeatedUnansweredRefreshesAsync()
    {
        const int limit = 2;
        const int ceiling = 4;
        const int chunks = 20;
        var now = DateTimeOffset.UtcNow;
        var tokenRequests = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            if (Interlocked.Increment(ref tokenRequests) == 1)
            {
                return Task.FromResult(("authkey=refused", now.UtcDateTime.AddHours(1)));
            }
            return Task.FromException<(string, DateTime)>(new TaskCanceledException("A task was canceled."));
        });
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden))),
            "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        bool? completed = null;
        var failure = await Record.ExceptionAsync(async () =>
            completed = await RunDownloadAsync(handler, budget, limit, chunks).WaitAsync(TimeSpan.FromSeconds(20)));

        if (failure is SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable })
        {
            return null;
        }

        return $"large pass ({chunks} chunks at ceiling {ceiling}, 403 on initial token and {tokenRequests - 1} unanswered refreshes in a row): "
            + (failure == null ? $"returned {completed} instead of throwing SteamConnectionException" : $"threw {failure.GetType().Name}: {failure.Message}");
    }

    private static Task<bool> RunDownloadAsync(DownloadHandler handler, RequestBudget budget, int limit, int chunks) =>
        Task.Run(async () =>
        {
            var options = new RunOptions { AppIds = new[] { AppId.ToString(System.Globalization.CultureInfo.InvariantCulture) }, MaxConcurrency = limit };
            var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
            PrefillRun.Current.Value = run;
            return await handler.DownloadQueuedChunksAsync(
                Enumerable.Repeat(default(QueuedRequest), chunks).ToList(), run.Arguments, appId: AppId);
        });
}
