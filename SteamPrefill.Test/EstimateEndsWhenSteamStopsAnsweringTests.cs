using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class EstimateEndsWhenSteamStopsAnsweringTests
{
    // The app metadata loaded, then Steam stopped answering account requests: SteamKit ends every job on the session's
    // one-at-a-time chain after its 10 s job timeout as a canceled task.  A size estimate of several games must end as a
    // Steam failure, instead of paying that timeout once per game and answering each one "Failed to calculate size".
    [Fact(Timeout = 60_000)]
    public async Task ASizeEstimateWhoseManifestCodeRequestsSteamNeverAnswers_EndsAsASteamFailure()
    {
        var unanswered = new CancellationToken(canceled: true);
        Steam3Session? session = null;
        using var harness = new ManagerHarness(manifestCode: _ =>
            session!.RequestAsync(() => Task.FromCanceled<ulong>(unanswered)));
        session = harness.Session;
        var apps = Enumerable.Range(0, 5).Select(index => (uint)(4100 + index * 10)).ToList();
        foreach (var app in apps) harness.AddGame(app);

        List<Api.AppStatus>? statuses = null;
        var failure = await Record.ExceptionAsync(async () =>
            statuses = await harness.Manager.GetSelectedAppsStatusAsync(apps));

        Assert.True(failure is SteamConnectionException,
            $"Steam answered none of the {apps.Count} manifest-code requests of a size estimate, and the estimate "
            + (failure == null
                ? "answered " + string.Join(", ", statuses!.Select(status => $"app {status.AppId}: {status.UnavailableReason}"))
                : $"ended with {failure.GetType().Name}: {failure.Message}")
            + ", not as a Steam failure");
    }
}
