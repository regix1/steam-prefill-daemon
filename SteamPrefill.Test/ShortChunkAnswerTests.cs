using SteamPrefill.Api;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class ShortChunkAnswerTests
{
    private const uint GameId = 4_100_000;

    // The cache answers the game's only chunk with success and fewer bytes than the manifest names.  The game ends as
    // failed and leaves no baseline, and the next run downloads it.
    [Theory(Timeout = 60_000)]
    [InlineData(0)]
    [InlineData(2)]
    public async Task AChunkThatStaysShort_FailsTheGameUntilARunGetsItWhole(int length)
    {
        using ManagerHarness harness = CreateHarness();
        harness.Chunks.AnswerLength = _ => length;

        PrefillPage first = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, GameId);

        Assert.Equal("failed", first.Operation.State);
        Assert.Equal("failed", Assert.Single(first.Items).Result);
        Assert.Equal(3, harness.Chunks.Requests);
        Assert.Null(harness.Baselines.Get(GameId + 1, AppConfig.DefaultCacheGeneration));

        harness.Chunks.AnswerLength = _ => 3;
        PrefillPage second = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, GameId);

        Assert.Equal("completed", second.Operation.State);
        Assert.Equal("completed", Assert.Single(second.Items).Result);
        Assert.NotNull(harness.Baselines.Get(GameId + 1, AppConfig.DefaultCacheGeneration));
    }

    [Fact(Timeout = 60_000)]
    public async Task AnEmptyAnswer_IsAskedForAgain()
    {
        using ManagerHarness harness = CreateHarness();
        harness.Chunks.AnswerLength = number => number == 1 ? 0 : 3;

        PrefillPage page = await GameNamesAndMissingAnswersTests.PrefillAsync(harness, GameId);

        Assert.Equal("completed", page.Operation.State);
        Assert.Equal(2, harness.Chunks.Requests);
    }

    private static ManagerHarness CreateHarness()
    {
        var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGame(GameId);
        return harness;
    }
}
