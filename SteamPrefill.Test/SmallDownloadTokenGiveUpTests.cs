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

public sealed class SmallDownloadTokenGiveUpTests
{
    // A prefill run at the default request ceiling downloads a game of fewer chunks than two waves of that ceiling,
    // and Steam has stopped answering CDN-token requests: SteamKit ends each one after 10 s as a canceled task.  The
    // cache would serve every chunk, so the download must end as a Steam failure, not as an ordinary download failure
    // after every pass failed every chunk on its token.
    [Fact(Timeout = 60_000)]
    public async Task TokenRequestsSteamNeverAnswersForASmallGame_EndTheDownloadAsASteamFailure()
    {
        const int ceiling = 128;
        const int limit = 4;
        const int chunks = 40;
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(Array.Empty<Server>()), (_, _, _) =>
            Task.FromException<(string, DateTime)>(new TaskCanceledException("A task was canceled.")));
        pool.AvailableServerEndpoints.Push((Server)new DnsEndPoint("domestic.invalid", 80));
        using var handler = new DownloadHandler(new TestConsole(), pool, new CallbackHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1 }) })),
            "cache.invalid");
        using var budget = new RequestBudget(ceiling);

        // The download runs on its own flow, so it sees its own PrefillRun.Current.
        bool? downloaded = null;
        var failure = await Record.ExceptionAsync(async () => downloaded = await Task.Run(async () =>
        {
            var options = new RunOptions { AppIds = ["1172470"], MaxConcurrency = limit };
            var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
            PrefillRun.Current.Value = run;
            return await handler.DownloadQueuedChunksAsync(
                Enumerable.Repeat(default(QueuedRequest), chunks).ToList(), run.Arguments, appId: 1172470);
        }));

        Assert.True(failure is SteamConnectionException,
            $"Steam answered none of the CDN-token requests of a {chunks}-chunk game in a run at the {ceiling} ceiling, "
            + "and the download ended "
            + (failure == null ? $"returning {downloaded}" : $"with {failure.GetType().Name}: {failure.Message}")
            + ", not as a Steam failure");
    }
}
