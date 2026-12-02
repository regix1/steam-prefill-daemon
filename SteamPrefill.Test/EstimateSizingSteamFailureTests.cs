using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class EstimateSizingSteamFailureTests
{
    // SteamKit ends a manifest-code job Steam never answers as a canceled task.  That leaves one game of the size
    // estimate without a size, and the estimate already answers such a game as "size-failed", so it must not end the
    // whole estimate and take every other game's size with it.
    [Fact(Timeout = 60_000)]
    public async Task AManifestCodeSteamLeavesUnanswered_AnswersTheGameAsSizeFailed()
    {
        using var harness = new ManagerHarness(manifestCode: _ => Task.FromCanceled<ulong>(new CancellationToken(canceled: true)));
        harness.AddGame(4100);

        List<Api.AppStatus>? statuses = null;
        var failure = await Record.ExceptionAsync(async () =>
            statuses = await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4100 }));

        Assert.True(failure == null,
            $"one manifest-code request Steam left unanswered ended the whole size estimate: {failure?.GetType().Name}: {failure?.Message}");
        var status = Assert.Single(statuses!);
        Assert.Equal("size-failed", status.UnavailableReasonCode);
    }
}
