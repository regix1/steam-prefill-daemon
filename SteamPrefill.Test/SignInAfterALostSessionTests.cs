using System.Text.Json;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginFileTests;

namespace SteamPrefill.Test;

/// <summary>
/// A person signs in again right after Steam dropped the session, while a run of that session still stops or the message
/// about the loss is still going out. The sign-in counts from its first moment, and waits for the run by itself.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SignInAfterALostSessionTests : IDisposable
{
    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    // The run ignores its cancel until this is set.
    private readonly TaskCompletionSource _runEnds = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly string _token = StoredLoginTests.Token(30);

    public void Dispose()
    {
        SocketCommandInterface.RunDrainLimit = TimeSpan.FromSeconds(25);
        _emptyConfig.Dispose();
    }

    [Theory(Timeout = 60_000)]
    [InlineData("login")]
    [InlineData("provide-auto-login")]
    public async Task ASignInWaitsForTheRunOfTheLostSessionAsync(string command)
    {
        await using var steam = new SteamOnThisMachine { RefreshToken = _token };
        await using ConnectedDaemon daemon = await StartWithAStuckRunAsync();
        LoseTheSession(daemon);
        _ = steam.AnswerNextSignIn(daemon.Commands);

        Task<JsonElement> signIn = daemon.SignInAsync(command, "saved-user", _token);
        await daemon.WaitForStatusAsync(status => ConnectedDaemon.Flag(status, "isLoggingIn"), TimeSpan.FromSeconds(1));
        await Task.Delay(300);
        Assert.Empty(daemon.Questions);
        Assert.Empty(steam.Logons);
        Assert.True(ConnectedDaemon.Flag(await daemon.StatusAsync(), "isLoggingIn"));

        _runEnds.SetResult();
        if (command == "login")
        {
            ConnectedDaemon.AssertSuccess(await signIn.WaitAsync(ConnectedDaemon.Limit));
            Assert.Equal("username", Text(await daemon.WaitForQuestionAsync(0), "credentialType"));
        }
        else
        {
            ConnectedDaemon.AssertSuccess(await signIn.WaitAsync(ConnectedDaemon.Limit));
            Assert.Equal([_token], steam.Logons);
        }
    }

    // The limit runs from the start of the sign-in, and the message about the lost session can still be going out then.
    [Theory(Timeout = 60_000)]
    [InlineData("login", false)]
    [InlineData("provide-auto-login", false)]
    [InlineData("login", true)]
    [InlineData("provide-auto-login", true)]
    public async Task ASignInGivesUpOnARunThatDoesNotEndAsync(string command, bool messageHeld)
    {
        SocketCommandInterface.RunDrainLimit = TimeSpan.FromMilliseconds(500);
        await using var steam = new SteamOnThisMachine();
        await using ConnectedDaemon daemon = await StartWithAStuckRunAsync();
        Assert.Equal("prefill-active", Text(await daemon.SendAsync("clear-cache").WaitAsync(ConnectedDaemon.Limit), "errorCode"));
        SemaphoreSlim? held = messageHeld ? await daemon.HoldMessagesAsync() : null;
        JsonElement failed;
        try
        {
            LoseTheSession(daemon);
            _ = steam.AnswerNextSignIn(daemon.Commands);
            _ = daemon.SignInAsync(command, "saved-user", _token);
            await daemon.WaitForStatusAsync(status => ConnectedDaemon.Flag(status, "isLoggingIn"));
            failed = await daemon.WaitForStatusAsync(status => !ConnectedDaemon.Flag(status, "isLoggingIn"), TimeSpan.FromSeconds(2));
        }
        finally
        {
            held?.Release();
        }

        Assert.Equal("prefill-active", Text(failed, "signInFailure"));
        Assert.True(Runs(daemon).IsRunning, "the sign-in ended the run");
        JsonElement ended = await daemon.WaitForStateAsync(state => Text(state, "errorCode") == "login-failed");
        Assert.Equal("prefill-active", Text(ended, "reasonCode"));
        Assert.Equal(Text(failed, "signInFailureMessage"), Text(ended, "message"));
        Assert.False(ConnectedDaemon.Flag(await daemon.SendAsync("clear-cache").WaitAsync(ConnectedDaemon.Limit), "success"));
        Assert.Empty(daemon.Questions);
        Assert.Empty(steam.Logons);

        SocketCommandInterface.RunDrainLimit = TimeSpan.FromSeconds(25);
        _ = daemon.SignInAsync(command, "saved-user", _token);
        JsonElement next = await daemon.WaitForStatusAsync(status => ConnectedDaemon.Flag(status, "isLoggingIn"), TimeSpan.FromSeconds(1));
        Assert.Null(Text(next, "signInFailure"));
        _runEnds.SetResult();
    }

    [Theory(Timeout = 60_000)]
    [InlineData("login", "cancel-login", false)]
    [InlineData("login", "cancel-login", true)]
    [InlineData("login", "logout", false)]
    [InlineData("login", "logout", true)]
    [InlineData("provide-auto-login", "cancel-login", false)]
    [InlineData("provide-auto-login", "cancel-login", true)]
    [InlineData("provide-auto-login", "logout", false)]
    [InlineData("provide-auto-login", "logout", true)]
    public async Task ASignInThatWaitsForARunEndsWithinASecondAsync(string command, string end, bool messageHeld)
    {
        await using var steam = new SteamOnThisMachine();
        await using ConnectedDaemon daemon = await StartWithAStuckRunAsync();
        SemaphoreSlim? held = messageHeld ? await daemon.HoldMessagesAsync() : null;
        Task<JsonElement> ending;
        JsonElement status;
        try
        {
            LoseTheSession(daemon);
            _ = steam.AnswerNextSignIn(daemon.Commands);
            _ = daemon.SignInAsync(command, "saved-user", _token);
            await daemon.WaitForStatusAsync(answer => ConnectedDaemon.Flag(answer, "isLoggingIn"));

            ending = daemon.SendAsync(end);
            await ConcurrentPrefillTests.WaitUntilAsync(
                () => !(bool)DaemonReliabilityTests.PrivateField(daemon.Commands, "_isLoggingIn").GetValue(daemon.Commands)!)
                .WaitAsync(TimeSpan.FromSeconds(1));
        }
        finally
        {
            held?.Release();
        }
        status = await daemon.WaitForStatusAsync(answer => !ConnectedDaemon.Flag(answer, "isLoggingIn"), TimeSpan.FromSeconds(1));

        Assert.True(Runs(daemon).IsRunning, "the run ended, so this proves nothing");
        Assert.Null(Text(status, "signInFailure"));
        // A log out still waits for the run, and a cancel does not.
        if (end == "logout")
        {
            await Task.Delay(300);
            Assert.False(ending.IsCompleted, "the log out did not wait for the run");
            _runEnds.SetResult();
        }
        ConnectedDaemon.AssertSuccess(await ending.WaitAsync(ConnectedDaemon.Limit));
        _runEnds.TrySetResult();
        await Task.Delay(300);
        Assert.Empty(daemon.Questions);
        Assert.Empty(steam.Logons);
        Assert.False(ConnectedDaemon.Flag(await daemon.StatusAsync(), "isLoggingIn"), "the sign-in went on after its end");
    }

    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyADaemonThatStillRunsAsksForASignInAsync(bool stopping)
    {
        using var commands = new SocketCommandInterface(0);
        if (stopping)
        {
            await commands.StopAsync();
        }

        CommandResponse answer = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "games", Type = "get-owned-games" });

        Assert.False(answer.Success);
        Assert.Equal(!stopping, answer.RequiresLogin);
        if (stopping)
        {
            Assert.Equal("The prefill daemon could not complete the request. Try again.", answer.Error);
        }
    }

    // A signed-in daemon whose run does not end by itself. It ends after a while in case the test fails before that.
    private async Task<ConnectedDaemon> StartWithAStuckRunAsync()
    {
        ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        SteamPrefillApi api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        DaemonReliabilityTests.PrivateField(daemon.Commands, "_api").SetValue(daemon.Commands, api);
        await Runs(daemon).StartAsync(_ => _runEnds.Task.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.True(ConnectedDaemon.Flag(await daemon.StatusAsync(), "isLoggedIn"));
        return daemon;
    }

    private static OwnedOperationCoordinator Runs(ConnectedDaemon daemon)
        => (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(daemon.Commands, "_prefillOperation").GetValue(daemon.Commands)!;

    private static void LoseTheSession(ConnectedDaemon daemon)
    {
        var api = (SteamPrefillApi)DaemonReliabilityTests.PrivateField(daemon.Commands, "_api").GetValue(daemon.Commands)!;
        var manager = (SteamManager)DaemonReliabilityTests.PrivateField(api, "_steamManager").GetValue(api)!;
        object session = DaemonReliabilityTests.PrivateField(manager, "_steam3").GetValue(manager)!;
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, false);
        DaemonReliabilityTests.RaiseAuthenticationLost(daemon.Commands, api, null);
    }
}
