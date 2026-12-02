using SteamPrefill.Api;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

// A version 2 cache check proves an app Outdated before it sizes the update, and the size is an extra: a sizing
// step that Steam leaves unanswered, or that outlasts the check's deadline, may leave the size at 0, but it must not
// take the Outdated answer away.
[Collection("SteamAccountFile")]
public sealed class UpdateSizingKeepsTheOutdatedAnswerTests
{
    private const uint OutdatedApp = 4100;
    private const uint CurrentApp = 4200;
    private const string Generation = "g1";

    public enum DeadlinePassesDuring
    {
        TheManifestCodeRequest,
        TheManifestDownload
    }

    [Fact(Timeout = 60_000)]
    public async Task AManifestCodeRequestSteamLeavesUnanswered_KeepsEveryAppsAnswer()
    {
        // SteamKit ends a job Steam never answers after 10 s as a canceled task.
        using var harness = new ManagerHarness(manifestCode: _ => Task.FromCanceled<ulong>(new CancellationToken(canceled: true)));
        var outdatedDepot = harness.AddOutdatedGame(OutdatedApp, Generation);
        var current = harness.AddGame(CurrentApp).Depots[0];

        var answer = await InvokeAsync(harness.Commands, new CommandRequest
        {
            Id = Guid.NewGuid().ToString("D"),
            Type = "check-cache-status",
            Parameters = new()
            {
                ["cacheStatusVersion"] = "2",
                ["appIds"] = $"[{OutdatedApp},{CurrentApp}]",
                ["cachedDepots"] = $"[{{\"appId\":{OutdatedApp},\"depotId\":{outdatedDepot},\"manifestId\":1}},"
                    + $"{{\"appId\":{CurrentApp},\"depotId\":{current.DepotId},\"manifestId\":{current.ManifestId}}}]",
                ["scope"] = $"[{{\"appId\":{OutdatedApp},\"authority\":\"Snapshot\"}},{{\"appId\":{CurrentApp},\"authority\":\"Snapshot\"}}]",
                ["expiresAtUtc"] = DateTimeOffset.UtcNow.AddMinutes(5).ToString("O"),
                ["cacheGeneration"] = Generation
            }
        });

        Assert.True(answer.Success,
            $"one manifest-code request Steam left unanswered while sizing app {OutdatedApp}'s update failed the whole "
            + $"check ({answer.ErrorCode}), so app {CurrentApp}, which the check proved Current, lost its answer too");
        var apps = Assert.IsType<CacheStatusResult>(answer.Data).Apps.ToDictionary(app => app.AppId);
        Assert.Equal(CacheOutcome.Outdated, apps[OutdatedApp].Outcome);
        Assert.Equal(0, apps[OutdatedApp].DownloadSize);
        Assert.Equal(CacheOutcome.Current, apps[CurrentApp].Outcome);
    }

    [Theory(Timeout = 60_000)]
    [InlineData(DeadlinePassesDuring.TheManifestCodeRequest)]
    [InlineData(DeadlinePassesDuring.TheManifestDownload)]
    public async Task TheDeadlinePassingWhileAnUpdateIsSized_KeepsTheAppOutdated(DeadlinePassesDuring step)
    {
        var clock = new CacheStatusClock(new DateTimeOffset(2026, 9, 21, 0, 0, 0, TimeSpan.Zero));
        var codeRequested = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var heldCode = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var harness = new ManagerHarness(
            manifestCode: _ =>
            {
                codeRequested.TrySetResult();
                return step == DeadlinePassesDuring.TheManifestCodeRequest ? heldCode.Task : Task.FromResult(1UL);
            },
            clock: clock);
        harness.AddOutdatedGame(OutdatedApp, Generation);

        var check = harness.CheckOutdatedAsync([OutdatedApp], clock.GetUtcNow().AddSeconds(10), Generation);
        if (step == DeadlinePassesDuring.TheManifestCodeRequest)
            await codeRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));
        else
            await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));
        // The check's reserve cancel fires 2 s before the deadline.
        clock.Advance(TimeSpan.FromSeconds(8));
        var status = Assert.Single((await check.WaitAsync(TimeSpan.FromSeconds(10))).Apps);

        Assert.True(status.Outcome == CacheOutcome.Outdated,
            $"the check's deadline passed during {step} for an app it had already proved Outdated, and the app came "
            + $"back {status.Outcome} ({status.Reason}) instead");
        Assert.Equal(0, status.DownloadSize);
    }
}
