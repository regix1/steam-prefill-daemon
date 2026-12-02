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
}
