using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using LancachePrefill.Common;
using Spectre.Console;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class CdnAuthorizationTests
{
    [Fact]
    public async Task Manifest403_RequestsAuthorizationAndRetriesTheSameDomesticServer()
    {
        var console = new TestConsole();
        var calls = new List<(string Host, string Token)>();
        var authorizations = 0;
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (app, depot, host) =>
        {
            Assert.Equal(1172470u, app);
            Assert.Equal(1172471u, depot);
            authorizations++;
            return Task.FromResult(("authkey=test-secret", DateTime.UtcNow.AddHours(1)));
        });
        var domestic = (Server)new DnsEndPoint("domestic.invalid", 80);
        pool.AvailableServerEndpoints.Push(domestic);
        var depot = new DepotInfo(new KeyValue("1172471"), 1172470) { ManifestId = (ulong)Random.Shared.NextInt64(1, long.MaxValue) };
        var manifest = (DepotManifest)RuntimeHelpers.GetUninitializedObject(typeof(DepotManifest));
        typeof(DepotManifest).GetProperty(nameof(DepotManifest.Files))!.SetValue(manifest, new List<DepotManifest.FileData>());
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, server, token) =>
        {
            calls.Add((server.Host!, token));
            return token == "authkey=test-secret"
                ? Task.FromResult(manifest)
                : Task.FromException<DepotManifest>(new SteamKitWebRequestException("403", new HttpResponseMessage(HttpStatusCode.Forbidden)));
        });
        try
        {
            var (manifests, skipped) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });
            Assert.Single(manifests);
            Assert.Empty(skipped);
            Assert.Equal(1, authorizations);
            Assert.Equal(new[] { ("domestic.invalid", (string)null!), ("domestic.invalid", "authkey=test-secret") }, calls);
            Assert.DoesNotContain("test-secret", console.Output, StringComparison.Ordinal);
        }
        finally { File.Delete(depot.ManifestFileName); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChunkRequests_IncludeCachedAuthorizationAndPreserveForceFlag(bool force)
    {
        var console = new TestConsole();
        var authorizations = 0;
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            Interlocked.Increment(ref authorizations);
            return Task.FromResult(("authkey=test-secret&expires=123", DateTime.UtcNow.AddHours(1)));
        });
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        var queries = new ConcurrentBag<string>();
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(request =>
        {
            queries.Add(request.RequestUri!.Query);
            return Task.FromResult(new HttpResponseMessage(request.RequestUri.Query.Contains("authkey=test-secret", StringComparison.Ordinal)
                ? HttpStatusCode.OK : HttpStatusCode.Forbidden)
            { Content = new ByteArrayContent(new byte[] { 1, 2, 3 }) });
        }), "cache.invalid");
        var failures = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx => failures = await handler.AttemptDownloadAsync(
            ctx, "Download", Enumerable.Repeat(default(QueuedRequest), 16).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 16 }, forceRecache: force, appId: 1172470));
        Assert.Empty(failures);
        Assert.Equal(16, queries.Count);
        Assert.All(queries, query => Assert.Equal(force ? "?nocache=1&authkey=test-secret&expires=123" : "?authkey=test-secret&expires=123", query));
        Assert.Equal(1, authorizations);
        Assert.DoesNotContain("test-secret", console.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Authorization_IsSharedAcrossConcurrentRequestsAndExpires()
    {
        var calls = 0;
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), async (_, _, _) =>
        {
            await Task.Yield();
            var number = Interlocked.Increment(ref calls);
            return ("authkey=" + number, clock.GetUtcNow().UtcDateTime.AddMinutes(10));
        }, clock);
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        var tokens = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => pool.GetCdnAuthTokenAsync(1172470, 1172471, server)));
        Assert.All(tokens, token => Assert.Equal("authkey=1", token));
        Assert.Equal(1, calls);
        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal("authkey=2", await pool.GetCdnAuthTokenAsync(1172470, 1172471, server));
        Assert.Equal("authkey=3", await pool.GetCdnAuthTokenAsync(1172470, 3893181, server));
        Assert.Equal("authkey=4", await pool.GetCdnAuthTokenAsync(1172470, 1172471, (Server)new DnsEndPoint("other.invalid", 80)));
    }

    [Fact]
    public async Task CancellingOneAuthorizationWaiter_DoesNotCancelOtherDownloaders()
    {
        var pending = new TaskCompletionSource<(string, DateTime)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) => { calls++; return pending.Task; });
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        using var cancellation = new CancellationTokenSource();
        var cancelled = pool.GetCdnAuthTokenAsync(1172470, 1172471, server, cancellation.Token);
        var survivor = pool.GetCdnAuthTokenAsync(1172470, 1172471, server);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        pending.SetResult(("authkey=valid", DateTime.UtcNow.AddHours(1)));
        Assert.Equal("authkey=valid", await survivor);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Manifest403_RefreshesARefusedUnexpiredTokenOnce()
    {
        var console = new TestConsole();
        var calls = 0;
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromResult(("authkey=" + Interlocked.Increment(ref calls), DateTime.UtcNow.AddHours(1))));
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        await pool.GetCdnAuthTokenAsync(1172470, 1172471, server);
        pool.AvailableServerEndpoints.Push(server);
        var depot = new DepotInfo(new KeyValue("1172471"), 1172470) { ManifestId = (ulong)Random.Shared.NextInt64(1, long.MaxValue) };
        var manifest = (DepotManifest)RuntimeHelpers.GetUninitializedObject(typeof(DepotManifest));
        typeof(DepotManifest).GetProperty(nameof(DepotManifest.Files))!.SetValue(manifest, new List<DepotManifest.FileData>());
        var usedTokens = new List<string>();
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, _, token) =>
        {
            usedTokens.Add(token);
            return token == "authkey=2" ? Task.FromResult(manifest)
                : Task.FromException<DepotManifest>(new SteamKitWebRequestException("403", new HttpResponseMessage(HttpStatusCode.Forbidden)));
        });
        try
        {
            var (manifests, skipped) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });
            Assert.Single(manifests);
            Assert.Empty(skipped);
            Assert.Equal(new[] { "authkey=1", "authkey=2" }, usedTokens);
            Assert.Equal(2, calls);
        }
        finally { File.Delete(depot.ManifestFileName); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConcurrentChunk403_RefreshesOnceBeforeRetrying(bool force)
    {
        var calls = 0;
        var arrivals = 0;
        var allRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromResult(("authkey=" + Interlocked.Increment(ref calls), DateTime.UtcNow.AddHours(1))));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        var queries = new ConcurrentBag<string>();
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(async request =>
        {
            var query = request.RequestUri!.Query;
            queries.Add(query);
            if (query.Contains("authkey=1", StringComparison.Ordinal))
            {
                if (Interlocked.Increment(ref arrivals) == 16) allRejected.TrySetResult();
                await allRejected.Task.WaitAsync(TimeSpan.FromSeconds(5));
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) };
        }), "cache.invalid");
        var failures = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx => failures = await handler.AttemptDownloadAsync(
            ctx, "Download", Enumerable.Repeat(default(QueuedRequest), 16).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 16 }, forceRecache: force, appId: 1172470));
        Assert.Empty(failures);
        Assert.Equal(2, calls);
        Assert.Equal(32, queries.Count);
        Assert.All(queries, query => Assert.Equal(force, query.Contains("nocache=1", StringComparison.Ordinal)));
    }

    // A 403 that outlasts the one token refresh, or one with no authorization to send, is Steam refusing this
    // account the depot, which is the same on every edge.  Dropping the edge for it cycled an app the account
    // may not download through the whole pool, one healthy edge per pass.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Chunk403_StopsAfterOneRetryAndKeepsTheEdge(bool authorized)
    {
        var calls = 0;
        var sends = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            var number = Interlocked.Increment(ref calls);
            (string Token, DateTime Expiration) answer = authorized
                ? ("authkey=" + number, DateTime.UtcNow.AddHours(1))
                : (null!, DateTime.UtcNow.AddMinutes(2));
            return Task.FromResult(answer);
        });
        foreach (var i in Enumerable.Range(0, 6))
            pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint($"edge-{i}.invalid", 80));
        var selectedHost = pool.AvailableServerEndpoints.First().Host;
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
        {
            Interlocked.Increment(ref sends);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        }), "cache.invalid");
        var failures = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx => failures = await handler.AttemptDownloadAsync(
            ctx, "Download", new List<QueuedRequest> { default },
            new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 1172470));
        Assert.Single(failures);
        Assert.Equal(authorized ? 2 : 1, calls);
        Assert.Equal(authorized ? 2 : 1, sends);
        Assert.Contains(pool.AvailableServerEndpoints, server => server.Host == selectedHost);
    }

    // A chunk waiting on Steam for its token, the first one or the refresh after a 403, held its share of the
    // request budget, and Steam answers one request at a time, so one slow answer starved every other run
    // downloading beside it.  The run whose token is late now holds no permit while it waits.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChunkWaitingForAToken_HoldsNoRequestPermit(bool refresh)
    {
        const int limit = 4;
        using var budget = new RequestBudget(limit);
        var lateToken = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenWaiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var lateCalls = 0;
        var latePool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            // With refresh set, the first token answers at once and the refresh after the edge's 403 is late.
            if (refresh && Interlocked.Increment(ref lateCalls) == 1)
                return Task.FromResult(("authkey=refused", DateTime.UtcNow.AddHours(1)));
            tokenWaiting.TrySetResult();
            return lateToken.Task;
        });
        latePool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("late.invalid", 80));
        using var lateHandler = new DownloadHandler(new TestConsole(), latePool, new CallbackHandler(request => Task.FromResult(
            request.RequestUri!.Query.Contains("authkey=late", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) }
                : new HttpResponseMessage(HttpStatusCode.Forbidden))), "cache.invalid");

        var otherPool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromResult(("authkey=other", DateTime.UtcNow.AddHours(1))));
        otherPool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("other.invalid", 80));
        var inFlight = 0;
        var fullLimit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseOther = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var otherHandler = new DownloadHandler(new TestConsole(), otherPool, new CallbackHandler(async _ =>
        {
            if (Interlocked.Increment(ref inFlight) == limit) fullLimit.TrySetResult();
            await releaseOther.Task;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) };
        }), "cache.invalid");

        // Each run downloads on its own flow, so each sees its own PrefillRun.Current.
        Task<ConcurrentBag<QueuedRequest>> StartRun(DownloadHandler handler) => Task.Run(async () =>
        {
            var options = new RunOptions { AppIds = ["1172470"], MaxConcurrency = limit };
            var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
            PrefillRun.Current.Value = run;
            var failures = new ConcurrentBag<QueuedRequest>();
            await new TestConsole().Progress().StartAsync(async ctx => failures = await handler.AttemptDownloadAsync(
                ctx, "Download", Enumerable.Repeat(default(QueuedRequest), limit).ToList(), run.Arguments, appId: 1172470));
            return failures;
        });

        var lateRun = StartRun(lateHandler);
        Task<ConcurrentBag<QueuedRequest>> otherRun = null!;
        try
        {
            await tokenWaiting.Task.WaitAsync(TimeSpan.FromSeconds(5));
            otherRun = StartRun(otherHandler);
            await fullLimit.Task.WaitAsync(TimeSpan.FromSeconds(5));
            // Every permit in use belongs to the other run, so the run waiting on its token holds none.
            Assert.Equal(limit, budget.ActiveRequests);
        }
        finally
        {
            lateToken.TrySetResult(("authkey=late", DateTime.UtcNow.AddHours(1)));
            releaseOther.TrySetResult();
        }
        Assert.Empty(await lateRun.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Empty(await otherRun.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    // The per-request timeout counted the wait for Steam's token, so a slow token answer timed the chunk out
    // as if the edge had stopped answering, and the healthy edge was dropped.
    [Fact]
    public async Task SlowTokenAnswer_IsNotCountedAgainstTheEdge()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), async (_, _, _) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(1));
            return ("authkey=slow", DateTime.UtcNow.AddHours(1));
        });
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        pool.AvailableServerEndpoints.Push(server);
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })), "cache.invalid");
        typeof(DownloadHandler).GetField("_perRequestTimeout", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(handler, TimeSpan.FromMilliseconds(200));
        var failures = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx => failures = await handler.AttemptDownloadAsync(
            ctx, "Download", Enumerable.Repeat(default(QueuedRequest), 4).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 4 }, appId: 1172470));
        Assert.Empty(failures);
        Assert.Contains(pool.AvailableServerEndpoints, available => available.Host == server.Host);
    }

    // A plain retry of a chunk that failed on a cache miss is fetched and stored by the cache, and a retry of a chunk
    // the cache holds is a hit, so only a Force run may send its retries past the cache.  A retry that always
    // bypassed it sent every failed chunk of a plain run to the internet again.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChunkRetries_BypassTheCacheOnlyOnAForceRun(bool force)
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromResult(("authkey=1", DateTime.UtcNow.AddHours(1))));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        var queries = new ConcurrentBag<string>();
        var answered = 0;
        // 404 rather than a 5xx, which would drop the only server before the retry pass.
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(request =>
        {
            queries.Add(request.RequestUri!.Query);
            return Task.FromResult(Interlocked.Increment(ref answered) <= 16
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) });
        }), "cache.invalid");
        Assert.True(await handler.DownloadQueuedChunksAsync(Enumerable.Repeat(default(QueuedRequest), 16).ToList(),
            new DownloadArguments { Force = force, MaxConcurrentRequests = 16 }, appId: 1172470));
        Assert.Equal(32, queries.Count);
        Assert.All(queries, query => Assert.Equal(force, query.Contains("nocache=1", StringComparison.Ordinal)));
    }

    // A token request that fails is not cached, so each chunk asks again on its own.  A failure of the request made
    // before the pass must cost nothing more than that, not end the whole download.
    [Fact]
    public async Task FailedTokenRequestBeforeThePass_DoesNotEndTheDownload()
    {
        var calls = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
                return Task.FromException<(string, DateTime)>(new InvalidOperationException("Steam did not answer"));
            return Task.FromResult(("authkey=1", DateTime.UtcNow.AddHours(1)));
        });
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");
        Assert.True(await handler.DownloadQueuedChunksAsync(Enumerable.Repeat(default(QueuedRequest), 4).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 4 }, appId: 1172470));
        Assert.Equal(2, calls);
    }

    // An answered token request clears an earlier unanswered request on the same server, so a single unanswered
    // refresh after a 403 later in the same pass is only one consecutive failure and must not end the download.
    [Fact(Timeout = 60_000)]
    public async Task OneFailedRefreshAfterAnAnsweredRequest_DoesNotEndTheDownload()
    {
        const int ceiling = 16;
        var now = DateTimeOffset.UtcNow;
        var clock = new CacheStatusClock(now);
        var allRefused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var everyChunkJoined = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var refreshReads = 0;
        clock.Read = () =>
        {
            if (allRefused.Task.IsCompleted && Interlocked.Increment(ref refreshReads) == ceiling)
            {
                everyChunkJoined.TrySetResult();
            }
        };
        var refresh = new TaskCompletionSource<(string Token, DateTime Expiration)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenRequests = 0;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Interlocked.Increment(ref tokenRequests) switch
            {
                1 => Task.FromException<(string, DateTime)>(new TaskCanceledException("A task was canceled.")),
                2 => Task.FromResult(("authkey=first", now.UtcDateTime.AddHours(1))),
                3 => refresh.Task,
                _ => Task.FromResult(("authkey=fresh", now.UtcDateTime.AddHours(1)))
            }, clock);
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        var refused = 0;
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(async request =>
        {
            if (request.RequestUri!.Query.Contains("authkey=fresh", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) };
            }
            if (Interlocked.Increment(ref refused) == ceiling)
            {
                allRefused.TrySetResult();
            }
            await allRefused.Task;
            return new HttpResponseMessage(HttpStatusCode.Forbidden);
        }), "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        var download = Task.Run(async () =>
        {
            var options = new RunOptions { AppIds = new[] { "1172470" }, MaxConcurrency = ceiling };
            var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
            PrefillRun.Current.Value = run;
            return await handler.DownloadQueuedChunksAsync(
                Enumerable.Repeat(default(QueuedRequest), ceiling).ToList(), run.Arguments, appId: 1172470);
        });

        Exception? failure;
        bool? completed = null;
        try
        {
            await everyChunkJoined.Task.WaitAsync(TimeSpan.FromSeconds(10));
            refresh.TrySetException(new TaskCanceledException("A task was canceled."));
        }
        finally
        {
            allRefused.TrySetResult();
            refresh.TrySetCanceled();
            failure = await Record.ExceptionAsync(async () => completed = await download.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        Assert.True(failure == null && completed == true,
            "one unanswered refresh after an earlier answered token request ended the download: "
            + $"{failure?.GetType().Name}: {failure?.Message} (completed={completed})");
    }

    // With nothing to authorize the chunk, the token request before the loop and the chunk's own request both fail.
    // That is two Steam token requests for the server failing in a row, so the first pass ends the download as a
    // Steam failure without sending the chunk or walking the retries.
    [Fact]
    public async Task TokenRequestsThatAlwaysFail_EndTheDownloadAsASteamFailure()
    {
        var calls = 0;
        var sends = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromException<(string, DateTime)>(new InvalidOperationException("Steam did not answer"));
        });
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
        {
            Interlocked.Increment(ref sends);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) });
        }), "cache.invalid");
        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(new List<QueuedRequest> { default },
            new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 1172470));
        Assert.True(failure is SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable, Stage: "cdn-token" },
            $"a one-chunk download whose every token request failed did not end as a Steam failure: {failure}");
        Assert.Equal(0, sends);
        Assert.Equal(2, calls);
    }

    // A token request ended by a lost sign-in fails as a canceled task, which reads as an edge that stopped answering.
    // It is Steam failing, so the chunks fail without the cache being reported down, the download ends as a Steam
    // failure once two Steam token requests for the server fail in a row, and the edge stays in the pool.
    [Fact]
    public async Task TokenRequestsEndedByALostSignIn_KeepTheEdge()
    {
        var sends = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromException<(string, DateTime)>(new TaskCanceledException("The sign-in was lost")));
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        pool.AvailableServerEndpoints.Push(server);
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
        {
            Interlocked.Increment(ref sends);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) });
        }), "cache.invalid");

        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(
            Enumerable.Repeat(default(QueuedRequest), 8).ToList(), new DownloadArguments { MaxConcurrentRequests = 2 }, appId: 1172470));

        Assert.True(failure is SteamConnectionException { Failure: SteamFailure.GameDetailsUnavailable },
            $"tokens that failed two waves in a row did not end the download as a Steam failure: {failure}");
        Assert.Equal(0, sends);
        Assert.Contains(pool.AvailableServerEndpoints, available => available.Host == server.Host);
    }

    // A session that stopped answering ends the download as a Steam failure.  The chunk still being sent beside it is
    // ended with the pass, and that says nothing about the edge, so the edge stays in the pool.
    [Fact]
    public async Task TokenRequestOnALostSession_EndsTheDownloadAndKeepsTheEdge()
    {
        var calls = 0;
        var arrivals = 0;
        var heldSendArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Interlocked.Increment(ref calls) == 1
                ? Task.FromResult(("authkey=1", DateTime.UtcNow.AddHours(1)))
                : Task.FromException<(string, DateTime)>(new SteamConnectionException(SteamFailure.GameDetailsUnavailable)));
        var server = (Server)new DnsEndPoint("domestic.invalid", 80);
        pool.AvailableServerEndpoints.Push(server);
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(async (_, cancellationToken) =>
        {
            // The first chunk is held at the edge; the second is refused, and its token refresh finds the session gone.
            if (Interlocked.Increment(ref arrivals) == 1)
            {
                heldSendArrived.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            await heldSendArrived.Task;
            return new HttpResponseMessage(HttpStatusCode.Forbidden);
        }), "cache.invalid");
        using var stop = new CancellationTokenSource();

        var download = handler.DownloadQueuedChunksAsync(Enumerable.Repeat(default(QueuedRequest), 2).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 2 }, appId: 1172470, cancellationToken: stop.Token);
        try
        {
            var failure = await Record.ExceptionAsync(() => download.WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.IsType<SteamConnectionException>(failure);
            Assert.Contains(pool.AvailableServerEndpoints, available => available.Host == server.Host);
        }
        finally
        {
            stop.Cancel();
        }
    }

    // When Steam hands back the token the edge just refused, asking again only gets the same string, so a key whose
    // refresh returned the refused token is not asked for again until that token expires.  Before, every later 403
    // for the key sent another request through the one-at-a-time Steam queue.
    [Fact]
    public async Task RefreshReturningTheRefusedToken_IsNotAskedForAgain()
    {
        var calls = new ConcurrentDictionary<string, int>();
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, host) =>
        {
            calls.AddOrUpdate(host, 1, (_, count) => count + 1);
            return Task.FromResult(("authkey=same", DateTime.UtcNow.AddHours(1)));
        });
        foreach (var i in Enumerable.Range(0, 6))
            pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint($"edge-{i}.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden))), "cache.invalid");
        // Three failures stay below the pass's stop at four failures in a row, so each pass returns its failures.
        Assert.False(await handler.DownloadQueuedChunksAsync(Enumerable.Repeat(default(QueuedRequest), 3).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 2 }, appId: 1172470));
        Assert.All(calls.Values, count => Assert.True(count <= 2, $"{count} token requests for one host"));
        Assert.NotEmpty(calls);
    }

    // The pool compares a token's expiry with the clock's UTC time.  SteamKit 3.4.0 builds CDNAuthToken.Expiration
    // with DateUtils.DateTimeFromUnixTime, so this pins that the value is UTC and the comparison needs no conversion.
    [Fact]
    public void CdnAuthTokenExpiration_IsUtc()
    {
        var expiration = DateUtils.DateTimeFromUnixTime(1_700_000_000);
        Assert.Equal(DateTimeKind.Utc, expiration.Kind);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000).UtcDateTime, expiration);
    }

    internal sealed class CallbackHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        public CallbackHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : this((request, _) => send(request))
        {
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}
