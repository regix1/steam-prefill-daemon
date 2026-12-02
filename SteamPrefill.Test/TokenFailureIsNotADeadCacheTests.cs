using System.Net;
using Spectre.Console.Testing;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

public sealed class TokenFailureIsNotADeadCacheTests
{
    // A lost or slow Steam session fails every CDN-token request, while the cache keeps serving every chunk it is
    // sent.  The download has more than two waves of chunks, so a token failure counted as a failed chunk trips the
    // source-down check and the run reports a dead cache for what is a Steam problem.
    [Fact]
    public async Task TokenRequestsThatAlwaysFail_DoNotReportTheCacheAsDown()
    {
        const int limit = 2;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromException<(string, DateTime)>(new InvalidOperationException("Steam did not answer")));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");

        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(
            Enumerable.Repeat(default(QueuedRequest), limit * 4).ToList(),
            new DownloadArguments { MaxConcurrentRequests = limit }, appId: 1172470));

        Assert.False(failure is TimeoutException, $"the cache was reported as down: {failure?.Message}");
    }
}
