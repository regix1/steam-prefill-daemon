using System.Net;
using Spectre.Console.Testing;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.CdnAuthorizationTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class RefillFailureKeepsTheSteamFailureTests
{
    // One pass, one server.  The first chunk fails with a 503, which drops the server, and the second chunk's token
    // refresh fails as a lost sign-in, which ends the pass.  Dropping the server starts a refill of the pool from
    // Steam, and that refill fails too, either at once or after the pass already ended.  The download still ends as
    // the Steam failure, so the run stops instead of going on app by app.
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefillFailingAfterASteamFailure_StillEndsTheDownloadAsTheSteamFailure(bool refillFailsAfterThePassEnds)
    {
        var refillAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var refillAnswer = new TaskCompletionSource<Server[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenRequests = 0;
        var console = new TestConsole();
        var pool = new CdnPool(console, () =>
        {
            refillAsked.TrySetResult();
            if (!refillFailsAfterThePassEnds)
            {
                refillAnswer.TrySetException(new InvalidOperationException("Steam did not list any CDN servers"));
            }
            return refillAnswer.Task;
        }, (_, _, _) => Interlocked.Increment(ref tokenRequests) == 1
            ? Task.FromResult(("authkey=1", DateTime.UtcNow.AddHours(1)))
            : Task.FromException<(string, DateTime)>(new SteamConnectionException(SteamFailure.AuthLost)));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(console, pool, new CallbackHandler(request =>
            Task.FromResult(new HttpResponseMessage(request.RequestUri!.AbsolutePath.EndsWith("/chunk/fault", StringComparison.Ordinal)
                ? HttpStatusCode.ServiceUnavailable
                : HttpStatusCode.Forbidden))), "cache.invalid");
        var queue = new List<QueuedRequest> { new() { ChunkId = "fault" }, new() { ChunkId = "refused" } };

        var download = handler.DownloadQueuedChunksAsync(queue, new DownloadArguments { MaxConcurrentRequests = 1 }, appId: 1172470);
        if (refillFailsAfterThePassEnds)
        {
            await refillAsked.Task;
            refillAnswer.TrySetException(new InvalidOperationException("Steam did not list any CDN servers"));
        }
        var failure = await Record.ExceptionAsync(() => download);

        Assert.True(failure is SteamConnectionException { Failure: SteamFailure.AuthLost },
            "a pool refill that failed after the pass ended on a lost sign-in replaced the Steam failure: "
            + $"{failure?.GetType().Name}: {failure?.Message}");
    }
}
