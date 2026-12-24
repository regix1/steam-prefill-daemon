using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// The disk with the temporary folder is full. The log, the saved region and the saved manifests are only copies, so
/// none of them may end the work that wanted to write them.
///
/// A folder in a file's place, or a file in a folder's place, fails the write on every system.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class FullDiskTests : IDisposable
{
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    [Fact(Timeout = 60_000)]
    public async Task ALogThatCannotBeWrittenLeavesLogInWorkingAsync()
    {
        var wrong = new List<string>();
        string? previousLogFile = FileLogger.LogFilePath;
        var commands = new SocketCommandInterface(0);
        var auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
        var login = new CommandRequest { Id = "login", Type = "login" };
        try
        {
            FileLogger.LogFilePath = Path.Combine(typeof(FullDiskTests).Assembly.Location, "app.log");
            await ConcurrentPrefillTests.InvokeAsync(commands, login);
            if (await Record.ExceptionAsync(() => ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null)) is not null)
            {
                wrong.Add("Log in never asked for the account name and gave no reason");
            }

            Exception? canceled = await Record.ExceptionAsync(async () => Assert.True((await ConcurrentPrefillTests.InvokeAsync(
                commands, new CommandRequest { Id = "cancel", Type = "cancel-login" }).WaitAsync(TimeSpan.FromSeconds(10))).Success));
            if (canceled is not null)
            {
                wrong.Add($"the cancel of that sign-in failed with {canceled.GetType().Name}");
            }

            FileLogger.LogFilePath = previousLogFile;
            await ConcurrentPrefillTests.InvokeAsync(commands, login);
            if (await Record.ExceptionAsync(() => ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null)) is not null)
            {
                wrong.Add("the next Log in, with free space again, never asked for the account name");
            }
        }
        finally
        {
            FileLogger.LogFilePath = previousLogFile;
            // A sign-in that failed on its log line fails the dispose too, which would hide the assert below.
            _ = Record.Exception(commands.Dispose);
        }

        Assert.True(wrong.Count == 0, "with a log that cannot be written, " + string.Join("; ", wrong));
    }

    [Fact(Timeout = 60_000)]
    public async Task ARegionThatCannotBeSavedLeavesTheSignInWorkingAsync()
    {
        string path = AppConfig.CachedCellIdPath;
        string? original = File.Exists(path) ? File.ReadAllText(path) : null;
        File.Delete(path);
        Directory.CreateDirectory(path);
        var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"));
        try
        {
            Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.OK);

            Assert.True(failure is null && session.IsAuthenticated,
                $"Steam accepted the log-on, but the region number could not be saved and the sign-in ended with {failure?.GetType().Name}: {failure?.Message}");
        }
        finally
        {
            _ = Record.Exception(session.Dispose);
            Directory.Delete(path);
            LogoutClearsStorageKeyTests.RestoreOrDelete(path, original != null, original);
        }
    }

    [Fact(Timeout = 60_000)]
    public async Task AManifestThatCannotBeSavedIsStillUsedAsync()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(Array.Empty<Server>()),
            (_, _, _) => Task.FromResult<(string, DateTime)>((null!, DateTime.UtcNow.AddMinutes(2))));
        for (int index = 0; index < 3; index++)
        {
            pool.AvailableServerEndpoints.Push(DaemonReliabilityTests.CreateCdnServer($"edge-{index}"));
        }
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL),
            (_, _, _, _) => Task.FromResult(new DepotManifest { Files = new List<DepotManifest.FileData>() }));
        DepotInfo depot = DaemonReliabilityTests.CreateUncachedDepot();
        Directory.CreateDirectory(depot.ManifestFileName);
        try
        {
            int loaded = 0;
            Exception? failure = await Record.ExceptionAsync(async () =>
                loaded = (await handler.GetAllManifestsAsync(new List<DepotInfo> { depot }).WaitAsync(TimeSpan.FromSeconds(50))).Manifests.Count);

            Assert.True(failure is null && loaded == 1,
                $"the manifest arrived, but its copy could not be saved and the game was not prefilled: {loaded} manifests, {failure?.GetType().Name}: {failure?.Message}");
        }
        finally
        {
            Directory.Delete(depot.ManifestFileName);
        }
    }
}
