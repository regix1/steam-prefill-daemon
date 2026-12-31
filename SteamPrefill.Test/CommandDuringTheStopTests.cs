using System.Text.RegularExpressions;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A stop closes the session before the daemon ends. A command that arrives then fails because of the stop, and must not
/// ask the person to sign in again.
/// </summary>
[Collection("SteamAccountFile")]
public sealed partial class CommandDuringTheStopTests : IDisposable
{
    private const string TryAgain = "The prefill daemon could not complete the request. Try again.";

    // Every command the daemon knows, from the list it chooses its handler by.
    private static readonly string[] Commands = KnownCommand()
        .Matches(File.ReadAllText(ShutdownCancelHandlerTests.FindSourceFile("SteamPrefill/Api/SocketCommandInterface.cs")))
        .Select(match => match.Groups[1].Value).Distinct().ToArray();

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    // Every command that asks for a sign-in while the daemon runs without one is sent once the stop has begun: while it
    // waits for a run, and after its end.
    [Theory(Timeout = 60_000)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NoCommandAsksForASignInOnceTheStopHasBegunAsync(bool whileItWaits)
    {
        string[] needASignIn = await CommandsThatNeedASignInAsync();
        using SocketCommandInterface commands = SignedIn(out Steam3Session session, out SteamPrefillApi api);
        using Steam3Session disposedSession = session;
        using SteamPrefillApi disposedApi = api;
        var runEnds = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runs = (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(commands, "_prefillOperation").GetValue(commands)!;
        await runs.StartAsync(_ => runEnds.Task);
        Task stop = commands.StopAsync();
        var stopping = (CancellationTokenSource)DaemonReliabilityTests.PrivateField(commands, "_cts").GetValue(commands)!;
        await ConcurrentPrefillTests.WaitUntilAsync(() => stopping.IsCancellationRequested
            && DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands) == null);
        if (!whileItWaits)
        {
            runEnds.SetResult();
            await stop;
        }

        var wrong = new List<string>();
        foreach (string command in needASignIn)
        {
            CommandResponse answer = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = command, Type = command });
            if (answer.RequiresLogin) { wrong.Add($"{command} asks for a sign-in: {answer.Error}"); }
            else if (answer.Success || answer.Error != TryAgain) { wrong.Add($"{command} was answered with success {answer.Success} and '{answer.Error}'"); }
        }
        Assert.Equal(whileItWaits, !stop.IsCompleted);
        runEnds.TrySetResult();
        await stop;

        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    // The session is closed and the stop is announced at nearly the same time. The commands go on without a pause until
    // one is sent after the announcement.
    [Fact(Timeout = 60_000)]
    public async Task TheFirstCommandAfterTheStopBeganAsksForNoSignInAsync()
    {
        const int Stops = 100;
        int asked = 0;
        for (int repeat = 0; repeat < Stops; repeat++)
        {
            using SocketCommandInterface commands = SignedIn(out Steam3Session session, out SteamPrefillApi api);
            using Steam3Session disposedSession = session;
            using SteamPrefillApi disposedApi = api;
            var stopping = (CancellationTokenSource)DaemonReliabilityTests.PrivateField(commands, "_cts").GetValue(commands)!;
            using var sending = new ManualResetEventSlim();
            Task<CommandResponse> sender = Task.Run(async () =>
            {
                while (true)
                {
                    bool begun = stopping.IsCancellationRequested;
                    CommandResponse answer = await ConcurrentPrefillTests.InvokeAsync(
                        commands, new CommandRequest { Id = "info", Type = "get-cache-info" });
                    sending.Set();
                    if (begun) { return answer; }
                }
            });
            sending.Wait();
            await commands.StopAsync();
            CommandResponse first = await sender;
            Assert.False(first.Success);
            if (first.RequiresLogin) { asked++; }
        }

        Assert.True(asked == 0, $"{asked} of {Stops} stops asked for a sign-in");
    }

    // A daemon that runs and has no sign-in still asks for one. That part passes with the released daemon too.
    private static async Task<string[]> CommandsThatNeedASignInAsync()
    {
        using var signedOut = new SocketCommandInterface(0);
        var needASignIn = new List<string>();
        // These two end the daemon of this test or start a sign-in at Steam, and both work without a sign-in.
        foreach (string command in Commands.Except(["shutdown", "login"]))
        {
            CommandResponse answer = await ConcurrentPrefillTests.InvokeAsync(signedOut, new CommandRequest { Id = command, Type = command });
            if (answer.RequiresLogin) { needASignIn.Add(command); }
        }
        Assert.Contains("prefill", needASignIn);
        Assert.Contains("get-owned-games", needASignIn);
        return needASignIn.ToArray();
    }

    private static SocketCommandInterface SignedIn(out Steam3Session session, out SteamPrefillApi api)
    {
        session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
        return commands;
    }

    [GeneratedRegex("""^\s+"([a-z-]+)" => (?:await )?Handle""", RegexOptions.Multiline)]
    private static partial Regex KnownCommand();
}
