using System.Net;
using Spectre.Console.Testing;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

public sealed class StalledAfterFirstBytesTests
{
    // The cache answers every chunk request and sends its first byte, then the body stalls until the request times
    // out.  Bytes of this download arrived, so the download must not end with the give-up that says not one byte
    // arrived.
    [Fact(Timeout = 60_000)]
    public async Task EveryRequestStallingAfterItsFirstByte_IsNotReportedAsNeverServing()
    {
        // Already ended, so each body's wait after its first byte ends at once the way the request's timeout ends it.
        var stall = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        stall.SetException(new TimeoutException("The request timed out after its first byte."));
        var bodies = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { DaemonReliabilityTests.CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints.Push(DaemonReliabilityTests.CreateCdnServer("cdn-0"));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(_ =>
        {
            Interlocked.Increment(ref bodies);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new BodyStream(new TaskCompletionSource(), stall, new int[1], 0))
            });
        }), "cache.invalid");

        var failure = await Record.ExceptionAsync(() => handler.DownloadQueuedChunksAsync(
            Enumerable.Repeat(default(QueuedRequest), 40).ToList(),
            new DownloadArguments { MaxConcurrentRequests = 2 }, appId: 1172470));

        Assert.True(bodies > 0, "no chunk request reached the cache, so this case proves nothing");
        Assert.True(failure == null,
            $"the first byte of each of {bodies} chunk requests arrived before its body stalled, and the download ended with: {failure?.Message}");
    }
}
