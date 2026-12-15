using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StatusReadsBesideAStalledManifestReadTests
{
    private const string Generation = "g1";
    private const uint StalledApp = 4100;
    private const uint AnsweredApp = 4110;
    // How long a read that does not wait on the stalled edge is given before the test ends it.
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(10);

    private enum Read { CacheCheck, SizeEstimate }

    private sealed record Answer(bool Sized, string Shown);

    // A cache check or a size estimate is canceled while its manifest download is still out, as when the manager
    // stops waiting for it, and the edge never answers that download.  The next cache check or size estimate, started
    // before or after that cancel, sizes its outdated app at once: the abandoned download keeps no turn of the next read.
    [Fact(Timeout = 120_000)]
    public async Task AReadCanceledWhileItsManifestDownloadIsOut_LeavesTheNextReadItsTurn()
    {
        var cases = (from first in new[] { Read.CacheCheck, Read.SizeEstimate }
                     from next in new[] { Read.CacheCheck, Read.SizeEstimate }
                     from nextStartsBeforeTheCancel in new[] { false, true }
                     select (first, next, nextStartsBeforeTheCancel)).ToList();

        var wrong = (await Task.WhenAll(cases.Select(item =>
            CanceledReadCaseAsync(item.first, item.next, item.nextStartsBeforeTheCancel)))).OfType<string>().ToList();

        Assert.True(cases.Count > 0, "no case was run");
        Assert.True(wrong.Count == 0,
            "a status read canceled while its manifest download was out kept the next status read from sizing:\n"
            + string.Join("\n", wrong));
    }

    // No prefill runs.  One status read's manifest download is out and the edge has not answered it.  A manifest
    // download of another app, asked for in the same cache check or in a cache check beside a size estimate, is sent
    // and sized at once, whichever app asks first.
    [Fact(Timeout = 120_000)]
    public async Task AStalledManifestDownloadOfOneStatusRead_LeavesTheOtherAppsSized()
    {
        var cases = (from stalledIn in new[] { Read.CacheCheck, Read.SizeEstimate }
                     from stalledAsksFirst in new[] { true, false }
                     select (stalledIn, stalledAsksFirst)).ToList();

        var wrong = (await Task.WhenAll(cases.Select(item =>
            StalledBesideCaseAsync(item.stalledIn, item.stalledAsksFirst)))).OfType<string>().ToList();

        Assert.True(cases.Count > 0, "no case was run");
        Assert.True(wrong.Count == 0,
            "with no prefill running, one stalled manifest download of a status read kept another app's update from "
            + "being sized:\n" + string.Join("\n", wrong));
    }

    // A version 2 cache check of more outdated apps than it sizes at once, every manifest download stalled.  Each app's
    // outcome needs only the baseline and the manifest ids, so when the deadline ends the check during the sizing,
    // every app still answers Outdated, with no size, and none answers that its status was unavailable.
    [Fact(Timeout = 60_000)]
    public async Task TheDeadlineDuringTheSizing_KeepsEveryAppsOutdatedOutcome()
    {
        var apps = Enumerable.Range(0, 7).Select(index => (uint)(4100 + index * 10)).ToList();
        await using var edge = new StalledEdge(apps, apps);
        var check = edge.CheckAsync(apps);
        Assert.True(await AnswersInTimeAsync(edge.StalledRead.Task), "the check sent no manifest download");

        edge.PassTheDeadline();
        var answered = (await check.WaitAsync(Guard)).Apps;

        var unavailable = answered.Where(app => app.Outcome != CacheOutcome.Outdated)
            .Select(app => $"app {app.AppId}: {app.Outcome} ({app.Reason})").ToList();
        Assert.True(answered.Count == apps.Count && unavailable.Count == 0,
            $"the deadline ended a check of {apps.Count} outdated apps while their updates were sized, and "
            + $"{unavailable.Count} of the {answered.Count} answers lost the outcome the check had proved: "
            + string.Join("; ", unavailable));
    }

    private static async Task<string?> CanceledReadCaseAsync(Read first, Read next, bool nextStartsBeforeTheCancel)
    {
        await using var edge = new StalledEdge([StalledApp, AnsweredApp], [StalledApp]);
        using var stop = new CancellationTokenSource();
        using var nextStop = new CancellationTokenSource();
        var firstRead = first == Read.CacheCheck
            ? (Task)edge.CheckAsync([StalledApp], stop.Token)
            : edge.Harness.Manager.GetSelectedAppsStatusAsync([StalledApp], cancellationToken: stop.Token);
        Assert.True(await AnswersInTimeAsync(edge.StalledRead.Task), $"the {first} sent no manifest download");

        Task<Answer>? nextRead = nextStartsBeforeTheCancel ? AnswerForAsync(edge, next, nextStop.Token) : null;
        stop.Cancel();
        await Record.ExceptionAsync(() => firstRead);
        nextRead ??= AnswerForAsync(edge, next, nextStop.Token);

        var inTime = await AnswersInTimeAsync(nextRead);
        if (!inTime)
        {
            if (next == Read.CacheCheck) edge.PassTheDeadline();
            else nextStop.Cancel();
        }
        Answer? answer = null;
        var failure = await Record.ExceptionAsync(async () => answer = await nextRead);
        if (inTime && answer is { Sized: true }) return null;

        var shown = answer is null ? $"ended with {failure?.GetType().Name}" : $"answered {answer.Shown}";
        var started = nextStartsBeforeTheCancel ? "before" : "after";
        return $"a {first} canceled while its manifest download was out, then a {next} started {started} the cancel: "
            + (inTime
                ? shown
                : $"still waited after {Guard.TotalSeconds:0} s, then {shown} "
                    + (next == Read.CacheCheck ? "at its deadline" : "once the test canceled it, as it has no deadline"));
    }

    private static async Task<string?> StalledBesideCaseAsync(Read stalledIn, bool stalledAsksFirst)
    {
        await using var edge = new StalledEdge([StalledApp, AnsweredApp], [StalledApp]);
        // The app that asks second asks for its manifest code only once the first app's manifest download is out.
        if (stalledAsksFirst) edge.HoldManifestCode(AnsweredApp, edge.StalledRead.Task);
        else edge.HoldManifestCode(StalledApp, edge.AnsweredRead.Task);
        var estimate = stalledIn == Read.SizeEstimate ? edge.Harness.Manager.GetSelectedAppsStatusAsync([StalledApp]) : null;
        var check = edge.CheckAsync(stalledIn == Read.CacheCheck ? new[] { StalledApp, AnsweredApp } : new[] { AnsweredApp });

        var sent = await AnswersInTimeAsync(edge.AnsweredRead.Task);
        // Once the other app's download was sent, the stalled one fails and its retries fail too, so every read ends
        // with no deadline; otherwise the check's deadline ends it.
        if (sent) edge.FailStalledReads();
        else edge.PassTheDeadline();
        var app = Assert.Single((await check.WaitAsync(TimeSpan.FromSeconds(30))).Apps, status => status.AppId == AnsweredApp);
        edge.FailStalledReads();
        if (estimate != null) await Record.ExceptionAsync(() => estimate.WaitAsync(TimeSpan.FromSeconds(30)));
        if (sent && app.Outcome == CacheOutcome.Outdated && app.DownloadSize == 3) return null;

        var beside = stalledIn == Read.CacheCheck ? "the same cache check" : "a size estimate beside the check";
        var order = stalledAsksFirst ? "the stalled app asked first" : "the answered app asked first";
        return $"stalled download in {beside}, {order}: app {AnsweredApp}'s manifest download was "
            + (sent ? "sent" : $"not sent within {Guard.TotalSeconds:0} s")
            + $", and the check answered it {app.Outcome} with size {app.DownloadSize}";
    }

    // What the read answers for the app whose manifest download the edge answers: sized when it carries the update's
    // 3 bytes.
    private static async Task<Answer> AnswerForAsync(StalledEdge edge, Read read, CancellationToken cancellationToken)
    {
        if (read == Read.CacheCheck)
        {
            var app = Assert.Single((await edge.CheckAsync([AnsweredApp], cancellationToken)).Apps);
            return new Answer(app.Outcome == CacheOutcome.Outdated && app.DownloadSize == 3,
                $"{app.Outcome} with size {app.DownloadSize}");
        }
        var status = Assert.Single(await edge.Harness.Manager.GetSelectedAppsStatusAsync([AnsweredApp], cancellationToken: cancellationToken));
        return new Answer(status.UnavailableReasonCode == null && status.DownloadSize == 3,
            $"size {status.DownloadSize}" + (status.UnavailableReasonCode == null ? "" : $" ({status.UnavailableReasonCode})"));
    }

    private static async Task<bool> AnswersInTimeAsync(Task read) => await Task.WhenAny(read, Task.Delay(Guard)) == read;

    // Outdated apps with baselines on a test clock.  The edge never answers a manifest download of a stalled app's depot,
    // until the test fails it, and answers every other one at once with one 3-byte chunk the baseline lacks.
    private sealed class StalledEdge : IAsyncDisposable
    {
        private readonly TaskCompletionSource<DepotManifest> _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Dictionary<uint, uint> _depotOfApp = new();
        private readonly Dictionary<uint, Task> _codeHolds = new();
        private readonly HashSet<uint> _stalledDepots = new();

        internal StalledEdge(IEnumerable<uint> apps, IEnumerable<uint> stalledApps)
        {
            Harness = new ManagerHarness(
                clock: Clock,
                manifestCode: async depot =>
                {
                    if (_codeHolds.TryGetValue(depot.DepotId, out var hold)) await hold;
                    return 1UL;
                },
                manifestDownload: depot =>
                {
                    if (_stalledDepots.Contains(depot.DepotId))
                    {
                        StalledRead.TrySetResult();
                        return _stalled.Task;
                    }
                    AnsweredRead.TrySetResult();
                    return Task.FromResult(OneChunkManifest());
                });
            foreach (var app in apps) _depotOfApp[app] = Harness.AddOutdatedGame(app, Generation);
            _stalledDepots.UnionWith(stalledApps.Select(app => _depotOfApp[app]));
        }

        internal CacheStatusClock Clock { get; } = new(DateTimeOffset.UtcNow);
        internal ManagerHarness Harness { get; }
        internal TaskCompletionSource StalledRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource AnsweredRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal void HoldManifestCode(uint app, Task until) => _codeHolds[_depotOfApp[app]] = until;

        internal void FailStalledReads() => _stalled.TrySetException(new HttpRequestException("The edge reset the connection."));

        // Ends a cache check that still waits, at its deadline.
        internal void PassTheDeadline() => Clock.Advance(TimeSpan.FromMinutes(5));

        // A check whose deadline is five minutes off on the test clock, so only PassTheDeadline ends it.
        internal Task<CacheStatusResult> CheckAsync(IReadOnlyCollection<uint> apps, CancellationToken cancellationToken = default) =>
            Harness.CheckOutdatedAsync(apps, Clock.GetUtcNow().AddMinutes(5), Generation, cancellationToken);

        // The harness dispose blocks until a continuation posted to the test's sync context runs, and that context has
        // one worker per core. Cases that dispose at the same time on it can hold every worker, so it runs off that context.
        public async ValueTask DisposeAsync()
        {
            FailStalledReads();
            await Task.Run(Harness.Dispose);
        }
    }
}
