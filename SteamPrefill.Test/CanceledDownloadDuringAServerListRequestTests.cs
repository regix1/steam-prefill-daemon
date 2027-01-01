using System.Collections.Concurrent;
using System.Net;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

/// <summary>
/// A download server that fails is dropped, and when few are left the daemon asks Steam for new ones. Steam can leave that
/// request without an answer. A canceled download ends without it, and its last report holds every byte that arrived.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class CanceledDownloadDuringAServerListRequestTests
{
    private const uint GameId = 4100;

    // The cancel comes while a chunk is still arriving, or after the last chunk, while the daemon waits for Steam. The
    // chunk has 3 bytes, and the first one arrives on its own.
    [Theory(Timeout = 60_000)]
    [InlineData(false, 1)]
    [InlineData(true, 3)]
    public async Task ACanceledDownloadEndsAtOnceWithAllItsBytesAsync(bool canceledWhileSteamIsAsked, long arrived)
    {
        DepotManifest manifest = OneChunkManifest();
        manifest.Files![0].Chunks.Add(new DepotManifest.ChunkData { ChunkID = Enumerable.Repeat((byte)1, 20).ToArray(), CompressedLength = 3 });
        using var harness = new ManagerHarness(manifestDownload: _ => Task.FromResult(manifest));
        harness.AddGame(GameId);

        // With five servers the daemon has enough, and with one less it asks Steam.
        Server[] servers = harness.Pool.AvailableServerEndpoints.Take(5).ToArray();
        harness.Pool.AvailableServerEndpoints = new ConcurrentStack<Server>(servers);
        var steamAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var steamAnswer = new TaskCompletionSource<Server[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        PrivateField(harness.Pool, "_requestServersAsync").SetValue(harness.Pool, () =>
        {
            steamAsked.TrySetResult();
            return steamAnswer.Task;
        });

        // The server refuses the first chunk and sends the second one.
        var firstByteArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var restOfTheChunk = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (canceledWhileSteamIsAsked) { restOfTheChunk.SetResult(); }
        int chunks = 0;
        using var chunkServer = new CdnAuthorizationTests.CallbackHandler(_ => Task.FromResult(Interlocked.Increment(ref chunks) == 1
            ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new BodyStream(firstByteArrived, restOfTheChunk, new int[1], 0)) }));
        long lastReport = -1;
        var chunkEnded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        PrivateField(harness.Manager, "_download").SetValue(harness.Manager, (IPrefillProgress run) =>
        {
            var reports = new CallbackProgress();
            reports.DownloadProgressUpdated += report =>
            {
                Interlocked.Exchange(ref lastReport, report.BytesDownloaded);
                run.OnDownloadProgress(report);
                chunkEnded.TrySetResult();
            };
            return new DownloadHandler(new TestConsole(), harness.Pool, chunkServer, "cache.invalid", reports);
        });

        CommandRequest download = await harness.StartRunAsync(("appIds", $"[{GameId}]"), ("maxConcurrency", "2"));
        await Task.WhenAll(canceledWhileSteamIsAsked ? [steamAsked.Task] : new[] { chunkEnded.Task, firstByteArrived.Task })
            .WaitAsync(TimeSpan.FromSeconds(10));
        CommandResponse cancel = await InvokeAsync(harness.Commands,
            new CommandRequest { Id = "cancel", Type = "cancel-prefill", Parameters = ManagerHarness.ParametersFor(download) });
        Assert.True(cancel.Success, cancel.Error);
        // Waits up to 5 seconds for the end.
        _ = await Record.ExceptionAsync(() => WaitUntilAsync(() => harness.Owner.GetOperation(download.Id)!.State == "canceled"));
        string state = harness.Owner.GetOperation(download.Id)!.State;
        long reported = Interlocked.Read(ref lastReport);
        steamAnswer.SetResult(servers);
        PrefillPage ended = await harness.EndRunAsync(download);

        Assert.True(state == "canceled", $"5 seconds after the cancel the prefill is still {state}, because Steam has not sent its list of download servers");
        Assert.Equal(arrived, reported);
        Assert.Equal("canceled", ended.Operation.State);
        Assert.Equal(arrived, ended.Operation.BytesTransferred);
    }
}
