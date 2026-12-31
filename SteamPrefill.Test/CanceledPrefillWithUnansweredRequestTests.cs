using System.Collections.Concurrent;
using System.Diagnostics;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

/// <summary>
/// Steam or a CDN edge can leave a request without an answer for minutes. A canceled prefill ends without it, and the next
/// one works in the same session.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class CanceledPrefillWithUnansweredRequestTests
{
    public enum Unanswered
    {
        ManifestCode,
        ServerList,
        Manifest
    }

    private readonly TaskCompletionSource _asked = new(TaskCreationOptions.RunContinuationsAsynchronously);
    // The first request gets no answer until this ends.
    private readonly TaskCompletionSource _noAnswer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _requests;

    [Theory(Timeout = 60_000)]
    [InlineData(Unanswered.ManifestCode)]
    [InlineData(Unanswered.ServerList)]
    [InlineData(Unanswered.Manifest)]
    public async Task ACanceledPrefillEndsWithinSecondsAndTheNextOneWorksAsync(Unanswered request)
    {
        Steam3Session? session = null;
        using var harness = new ManagerHarness(
            manifestCode: request == Unanswered.ManifestCode ? _ => AskSteamAsync(session!, 1UL) : null,
            manifestDownload: _ => request == Unanswered.Manifest ? AnswerAsync(OneChunkManifest()) : Task.FromResult(OneChunkManifest()));
        session = harness.Session;
        if (request == Unanswered.ServerList)
        {
            Server[] servers = harness.Pool.AvailableServerEndpoints.ToArray();
            harness.Pool.AvailableServerEndpoints = new ConcurrentStack<Server>();
            PrivateField(harness.Pool, "_requestServersAsync").SetValue(harness.Pool, () => AskSteamAsync(session, servers));
        }
        harness.AddGame(4100);
        harness.AddGame(4200);
        CommandRequest canceled = await harness.StartRunAsync(("appIds", "[4100]"));
        await _asked.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Stopwatch ending = Stopwatch.StartNew();
        CommandResponse cancel = await InvokeAsync(harness.Commands,
            new CommandRequest { Id = "cancel", Type = "cancel-prefill", Parameters = ManagerHarness.ParametersFor(canceled) });
        Assert.True(cancel.Success, cancel.Error);
        PrefillPage ended = await harness.EndRunAsync(canceled);

        Assert.True(ending.Elapsed < TimeSpan.FromSeconds(5), $"the canceled prefill took {ending.Elapsed}");
        Assert.Equal("canceled", ended.Operation.State);
        CommandRequest next = await harness.StartRunAsync(("appIds", "[4200]"));
        // SteamKit ends a request that Steam never answered as a canceled task.
        _noAnswer.SetCanceled();
        Assert.Equal("completed", (await harness.EndRunAsync(next)).Operation.State);
    }

    // A request on the session's own chain, where the next one waits behind it.
    private Task<T> AskSteamAsync<T>(Steam3Session session, T answer)
        => session.SendTimedAsync(() => AnswerAsync(answer), TimeSpan.FromSeconds(30), session.AuthLostToken);

    private async Task<T> AnswerAsync<T>(T answer)
    {
        if (Interlocked.Increment(ref _requests) == 1)
        {
            _asked.TrySetResult();
            await _noAnswer.Task;
        }
        return answer;
    }
}
