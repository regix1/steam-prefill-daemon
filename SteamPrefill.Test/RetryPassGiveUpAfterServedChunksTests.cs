using System.Net;
using Spectre.Console.Testing;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

public sealed class RetryPassGiveUpAfterServedChunksTests
{
    // The cache serves the first chunks of a game and then stops answering.  The first pass stops after two waves
    // of failures and hands the rest to a retry pass, which fails every chunk it sends.  The cache did serve this
    // download, so the download must not end with the give-up that says not one byte arrived.
    [Fact(Timeout = 60_000)]
    public async Task CacheThatStopsAfterServingChunks_IsNotReportedAsNeverServing()
    {
        const int served = 6;
        var sent = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { DaemonReliabilityTests.CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints.Push(DaemonReliabilityTests.CreateCdnServer("cdn-0"));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ => Task.FromResult(
            Interlocked.Increment(ref sent) <= served
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) }
                : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))), "cache.invalid");

        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(
            Enumerable.Repeat(default(QueuedRequest), 40).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 2 }, appId: 1172470));

        Assert.True(failure == null,
            $"the cache served {served} chunks of the download before it stopped answering, and the download ended with: {failure?.Message}");
    }
}
