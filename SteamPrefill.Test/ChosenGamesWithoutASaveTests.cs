using SteamPrefill.Api;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

/// <summary>
/// A Config folder that refuses the list of chosen games must not refuse the choice itself: the daemon holds it in memory,
/// and the newest choice counts, also when it is empty.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class ChosenGamesWithoutASaveTests : IDisposable
{
    // Holds the real Config folder aside until it is disposed, and opens a refused one first.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    // The whole folder is refused, or only the save is, and then the older list can still be read.
    [Theory]
    [InlineData(true, typeof(IOException))]
    [InlineData(false, typeof(UnauthorizedAccessException))]
    public async Task AChoiceThatCannotBeSavedIsAcceptedAndReadBackAsync(bool wholeFolder, Type refusal)
    {
        if (System.OperatingSystem.IsWindows()) { return; }

        using var harness = new ManagerHarness();
        Assert.Equal("accepted, read back: 4000", await ChooseAsync(harness, 4000));
        // A save writes this file first. A folder in its place refuses only the save.
        string newList = AppConfig.UserSelectedAppsPath + ".tmp";
        if (wholeFolder)
        {
            SavedLoginOutlivesRefusedReadsTests.RefuseFolder();
        }
        else
        {
            Directory.CreateDirectory(newList);
        }
        Assert.IsAssignableFrom(refusal, Record.Exception(() => File.WriteAllText(newList, "[]")));

        string[] answers =
        [
            await ChooseAsync(harness, 4100, 4200),
            await ChooseAsync(harness),
            await ChooseAsync(harness, 4300)
        ];

        string[] expected = ["accepted, read back: 4100,4200", "accepted, read back: ", "accepted, read back: 4300"];
        Assert.True(expected.SequenceEqual(answers), "two games, no games and one game were chosen, and the daemon answered:\n" + string.Join("\n", answers));
    }

    // Sends the choice as the manager does, then asks for the chosen games.
    private static async Task<string> ChooseAsync(ManagerHarness harness, params uint[] games)
    {
        CommandResponse chosen = await InvokeAsync(harness.Commands, new CommandRequest
        {
            Id = "choose",
            Type = "set-selected-apps",
            Parameters = new() { ["appIds"] = ManagerHarness.Json(games) }
        });
        CommandResponse read = await InvokeAsync(harness.Commands, new CommandRequest { Id = "read", Type = "get-selected-apps" });
        string list = read.Success ? string.Join(",", Assert.IsType<List<uint>>(read.Data)) : $"refused, {read.Error}";
        return $"{(chosen.Success ? "accepted" : $"refused, {chosen.Error}")}, read back: {list}";
    }
}
