using System.Diagnostics;
using System.Text.Json;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;
using static SteamPrefill.Test.SharedLoginFolderTests;

namespace SteamPrefill.Test;

/// <summary>
/// Steam accepted a login, and the Config folder does not take it. The person stays signed in, the daemon says that the
/// login is only in memory, and it is saved as soon as that works. A login of another account must not come back, and
/// neither must one that Steam refused.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class LoginThatCannotBeSavedTests : IDisposable
{
    private const string User = "saved-user";

    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;
    private static readonly string KeyPath = TokenStorageEncryption.KeyFilePath;

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private FullDisk? _disk;

    public void Dispose()
    {
        _emptyConfig.Dispose();
        _disk?.Dispose();
    }

    // The folder is broken after the sign-in has read the login file, while the person or Steam takes time to answer.
    [Theory(Timeout = 60_000)]
    [InlineData("login", "folder")]
    [InlineData("login", "disk")]
    [InlineData("login", "key")]
    [InlineData("provide-auto-login", "folder")]
    [InlineData("provide-auto-login", "disk")]
    [InlineData("provide-auto-login", "key")]
    public async Task ASignInWhoseLoginCannotBeSavedSucceedsAndIsSavedAtTheStopAsync(string command, string broken)
    {
        if (OperatingSystem.IsWindows() || (broken == "disk" && !FullDisk.CanBeFilled))
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        var logonAnswered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = token, CheckLogonAsync = () => logonAnswered.Task };
        await using (ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow)))
        {
            _ = steam.AnswerNextSignIn(daemon.Commands);
            Task<JsonElement>? savedLogin = null;
            if (command == "login")
            {
                JsonElement code = await daemon.LogInAsync(User);
                Break(broken);
                ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(code, "ABCDE"));
            }
            else
            {
                savedLogin = daemon.SignInAsync(command, User, token);
                await ConcurrentPrefillTests.WaitUntilAsync(() => !steam.Logons.IsEmpty);
                Break(broken);
            }
            logonAnswered.SetResult(EResult.OK);

            JsonElement signedIn = await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "state") == "logged-in");
            if (savedLogin != null)
            {
                ConnectedDaemon.AssertSuccess(await savedLogin.WaitAsync(ConnectedDaemon.Limit));
            }
            JsonElement status = await daemon.StatusAsync();
            string prefill = await PrefillAsync(daemon);
            Repair(broken);

            Assert.Equal("login-not-saved", SavedLoginFileTests.Text(signedIn, "reasonCode"));
            Assert.Null(SavedLoginFileTests.Text(signedIn, "errorCode"));
            Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"));
            Assert.Equal("login-not-saved", SavedLoginFileTests.Text(status, "loginSaveFailure"));
            Assert.Equal("completed", prefill);
            Assert.Equal([token], steam.Logons);
            Assert.False(File.Exists(AccountPath));
        }

        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // The login stays in memory for the next sign-in after a lost connection or a log-off by Steam, and LANCache Manager
    // must not replace the container then.
    [Theory(Timeout = 60_000)]
    [InlineData("the connection drops")]
    [InlineData("Steam logs the account off")]
    [InlineData("logout")]
    public async Task ADaemonThatIsNotSignedInNamesTheLoginItStillKeepsAsync(string ending)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using SteamPrefillApi api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
        SignInUnsaved(Load(), User, StoredLoginTests.Token(30));
        Assert.Equal("login-not-saved", (await StatusAsync(commands)).LoginSaveFailure);

        if (ending == "logout")
        {
            CommandResponse loggedOut = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "logout", Type = "logout" });
            Assert.True(loggedOut.Success, loggedOut.Error);
        }
        else
        {
            DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, false);
            DaemonReliabilityTests.RaiseAuthenticationLost(
                commands, api, ending == "the connection drops" ? null : EResult.LoggedInElsewhere);
        }

        StatusData status = await StatusAsync(commands);
        Assert.False(status.IsLoggedIn);
        Assert.Equal(ending == "logout" ? null : "login-not-saved", status.LoginSaveFailure);
    }

    // The login in memory is past its date, so it is never sent, and Steam cannot refuse it. The daemon gives it up before
    // it asks the person, and leaves the login alone that another container saved meanwhile.
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALoginPastItsDateIsNotNamedAnyMoreAsync(bool savedByTheOtherContainer)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        SignInUnsaved(Load(), User, StoredLoginTests.Token(-1));
        string? saved = savedByTheOtherContainer ? StoredLoginTests.Token(30) : null;
        if (saved != null)
        {
            WritePlainLogin("other-user", saved);
        }
        string? file = saved == null ? null : await File.ReadAllTextAsync(AccountPath);
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow));
        Assert.Equal("login-not-saved", SavedLoginFileTests.Text(await daemon.StatusAsync(), "loginSaveFailure"));

        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForQuestionAsync(0);
        JsonElement status = await daemon.StatusAsync();
        string? afterwards = File.Exists(AccountPath) ? await File.ReadAllTextAsync(AccountPath) : null;
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("cancel-login").WaitAsync(ConnectedDaemon.Limit));

        Assert.Null(SavedLoginFileTests.Text(status, "loginSaveFailure"));
        Assert.Equal(file, afterwards);
        Assert.Equal(saved, Load().AccessToken);
    }

    // The manager signs the container in again through a new session after the connection dropped.
    [Fact(Timeout = 60_000)]
    public async Task ANewSessionUsesTheLoginInMemoryAndSavesItOnceThatWorksAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        SignInUnsaved(Load(), User, token);
        RefuseFolder();
        // Its answers are not the saved ones, so a question to the person would change what is sent.
        var person = new StaticAuthProvider("typed-user", "typed-password");
        await using var steam = new SteamOnThisMachine();
        using (var second = new Steam3Session(new TestConsole(), person, save => save()))
        {
            Assert.Null(await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(second, disconnectAfterRefusal: false, EResult.OK));
            Assert.Equal((User, token), (second.Username, LoginOf(second)));
        }
        OpenFolder();
        Assert.Equal("login-not-saved", UserAccountStore.LoginSaveFailure);
        Assert.False(File.Exists(AccountPath));

        using (var third = new Steam3Session(new TestConsole(), person, save => save()))
        {
            Assert.Null(await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(third, disconnectAfterRefusal: false, EResult.OK));
            Assert.Equal((User, token), (third.Username, LoginOf(third)));
        }
        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // A refused key refuses every save and allows the delete. The file is in its plain form, so its account can be told.
    [Theory]
    [InlineData("other-user", false)]
    [InlineData("saved-user", true)]
    [InlineData("Saved-User", true)]
    public void OnlyTheLoginOfAnotherAccountIsDeletedWhenTheNewOneCannotBeSaved(string signedIn, bool stays)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        string token = StoredLoginTests.Token(30);
        TokenStorageEncryption.Encrypt("makes the key");
        WritePlainLogin(User, earlier);
        RefuseKey();
        string? code;
        try
        {
            UserAccountStore session = Load();
            Assert.Equal(earlier, session.AccessToken);
            session.SetCredentialsFromToken(signedIn, token);
            code = UserAccountStore.LoginSaveFailure;
            Assert.Equal((signedIn, token), (Load().CurrentUsername, Load().AccessToken));
        }
        finally
        {
            OpenKey();
        }

        Assert.Equal("login-not-saved", code);
        Assert.Equal(stays, File.Exists(AccountPath));
        Assert.Equal(stays ? earlier : null, RestartedLogin().AccessToken);
    }

    // The manager sends the login of the file again after a new sign-in of the same account could not be saved.
    [Fact]
    public void ALoginThatTheFileAlreadyHoldsCountsAsSaved()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string saved = StoredLoginTests.Token(30);
        TokenStorageEncryption.Encrypt("makes the key");
        WritePlainLogin(User, saved);
        RefuseKey();
        try
        {
            Load().SetCredentialsFromToken(User, StoredLoginTests.Token(30));
            Assert.Equal("login-not-saved", UserAccountStore.LoginSaveFailure);

            Load().SetCredentialsFromToken(User, saved);

            Assert.Null(UserAccountStore.LoginSaveFailure);
            Assert.Equal(saved, Load().AccessToken);
        }
        finally
        {
            OpenKey();
        }
        Assert.Equal(saved, RestartedLogin().AccessToken);
    }

    // The folder refuses the delete, or the account in the file cannot be told because its key is refused.
    [Theory]
    [InlineData("folder")]
    [InlineData("key")]
    public void TheLoginOfAnotherAccountThatStaysIsNamed(string refused)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        string token = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        UserAccountStore session = Load();
        Break(refused == "key" ? "saved key" : refused);
        session.SetCredentialsFromToken("other-user", token);
        string? code = UserAccountStore.LoginSaveFailure;
        Repair(refused == "key" ? "saved key" : refused);

        Assert.Equal("earlier-login-kept", code);
        Assert.Equal(token, Load().AccessToken);
        Assert.Equal(earlier, RestartedLogin().AccessToken);
    }

    // The file cannot be read any more when the second sign-in loads it. With another key its name was never read.
    [Theory]
    [InlineData("folder", "Saved-User", false, "login-not-saved")]
    [InlineData("saved key", "Saved-User", false, "login-not-saved")]
    [InlineData("folder", "third-user", false, "earlier-login-kept")]
    [InlineData("folder", "Saved-User", true, "earlier-login-kept")]
    public void ASecondUnsavedSignInKnowsWhoseLoginTheFileHolds(string refused, string second, bool otherKey, string expected)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        if (otherKey)
        {
            File.WriteAllText(KeyPath, System.Convert.ToBase64String(new byte[32]));
        }
        UserAccountStore session = Load();
        Break(refused);
        session.SetCredentialsFromToken("other-user", StoredLoginTests.Token(30));
        string? first = UserAccountStore.LoginSaveFailure;
        Load().SetCredentialsFromToken(second, StoredLoginTests.Token(30));
        string? code = UserAccountStore.LoginSaveFailure;
        Repair(refused);

        Assert.Equal("earlier-login-kept", first);
        Assert.Equal(expected, code);
        Assert.Equal(otherKey ? null : earlier, RestartedLogin().AccessToken);
    }

    // A login another container saved while Steam checked this one is not the one the sign-in read, so it is not deleted.
    [Fact]
    public void ALoginThatWasSavedMeanwhileIsNotDeleted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string newer = StoredLoginTests.Token(30);
        TokenStorageEncryption.Encrypt("makes the key");
        WritePlainLogin(User, StoredLoginTests.Token(30));
        RefuseKey();
        string? code;
        try
        {
            UserAccountStore session = Load();
            WritePlainLogin("third-user", newer);
            session.SetCredentialsFromToken("other-user", StoredLoginTests.Token(30));
            code = UserAccountStore.LoginSaveFailure;
        }
        finally
        {
            OpenKey();
        }

        Assert.Equal("earlier-login-kept", code);
        Assert.Equal(newer, RestartedLogin().AccessToken);
    }

    // The key is refused while Steam refuses the login of the file, so the file can neither be read nor changed.
    [Fact(Timeout = 60_000)]
    public async Task ARefusedLoginInAFileThatCannotBeChangedIsNotSentAgainAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string refused = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, refused);
        using (var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"), save => save()))
        {
            RefuseKey();
            Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.Revoked);
            OpenKey();
            Assert.Equal(EResult.Revoked, Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure).Result);
        }

        Assert.False(Load().AccessTokenIsValid(), "the next Log in sends the refused login again");
        // A login that somebody saved since is another one.
        string newer = StoredLoginTests.Token(30);
        WritePlainLogin(User, newer);
        Assert.Equal(newer, Load().AccessToken);
    }

    [Fact]
    public void ARefusedLoginThatCannotBeErasedIsDeletedWithItsFile()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        TokenStorageEncryption.Encrypt("makes the key");
        WritePlainLogin(User, StoredLoginTests.Token(30));
        RefuseKey();
        try
        {
            Load().EraseRefusedLogin();

            Assert.False(File.Exists(AccountPath), "the refused login stayed in the file");
        }
        finally
        {
            OpenKey();
        }
    }

    // Steam refuses a sent login that never was in the file. The file cannot be read at that moment.
    [Fact]
    public void ARefusedSentLoginLeavesTheSavedOneInUse()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string saved = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, saved);
        UserAccountStore session = Load();
        session.CurrentUsername = "sent-user";
        session.AccessToken = StoredLoginTests.Token(30);
        RefuseKey();
        try
        {
            session.EraseRefusedLogin();
        }
        finally
        {
            OpenKey();
        }

        Assert.Equal(saved, Load().AccessToken);
    }

    [Fact(Timeout = 60_000)]
    public async Task ARefusedLoginThatWasOnlyInMemoryBringsNoEarlierLoginBackAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        SignInUnsaved(Load(), "other-user", StoredLoginTests.Token(30));
        Assert.Equal("earlier-login-kept", UserAccountStore.LoginSaveFailure);
        using (var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"), save => save()))
        {
            Assert.IsType<SteamKit2.Authentication.AuthenticationException>(
                await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.Revoked));
        }

        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.False(Load().AccessTokenIsValid(), "the next Log in signs in with a login the person had replaced");
        await TryAgainAsync(NextTry.TheStop);
        Assert.Equal(earlier, RestartedLogin().AccessToken);
    }

    // The earlier login in the file is sent and refused while a newer sign-in waits in memory to take its place.
    [Fact]
    public void ANewerSignInInMemoryOutlivesTheRefusalOfTheLoginInTheFile()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        string newer = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        SignInUnsaved(Load(), "other-user", newer);
        UserAccountStore session = Load();
        session.AccessToken = earlier;

        session.EraseRefusedLogin();

        Assert.Equal(newer, Load().AccessToken);
        Assert.Equal("login-not-saved", UserAccountStore.LoginSaveFailure);
        Load().Save();
        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(newer, RestartedLogin().AccessToken);
    }

    // The folder works again, a run keeps the log out waiting, and the daemon stops meanwhile.
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALogOutForgetsALoginThatIsOnlyInMemoryAsync(bool stopWhileItWaits)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        SignInUnsaved(Load(), User, StoredLoginTests.Token(30));
        using var commands = new SocketCommandInterface(0);
        var runs = (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(commands, "_prefillOperation").GetValue(commands)!;
        var runEnds = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (stopWhileItWaits)
        {
            await runs.StartAsync(_ => runEnds.Task);
        }

        Task<CommandResponse> logOut = ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "logout", Type = "logout" });
        if (!stopWhileItWaits)
        {
            Assert.True((await logOut.WaitAsync(ConnectedDaemon.Limit)).Success);
        }
        Task stop = commands.StopAsync();
        await Task.Delay(200);
        Assert.Equal(stopWhileItWaits, !logOut.IsCompleted);
        runEnds.SetResult();
        await stop.WaitAsync(ConnectedDaemon.Limit);
        await logOut.WaitAsync(ConnectedDaemon.Limit);

        Assert.False(File.Exists(AccountPath), "the signed-out login was saved at the stop");
        Assert.Null(Load().AccessToken);
    }

    // Another container holds the lock file, and a canceled run needs its time to end beside that.
    [Fact(Timeout = 60_000)]
    public async Task TheLastSaveOfAStopWaitsForTheLockFileAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        SignInUnsaved(Load(), User, token);
        using var commands = new SocketCommandInterface(0);
        var runs = (OwnedOperationCoordinator)DaemonReliabilityTests.PrivateField(commands, "_prefillOperation").GetValue(commands)!;
        await runs.StartAsync(_ => Task.Delay(TimeSpan.FromSeconds(2)));

        Stopwatch stopping = Stopwatch.StartNew();
        Task stop;
        using (HoldLockFile())
        {
            stop = commands.StopAsync();
            await Task.Delay(TimeSpan.FromSeconds(1));
            Assert.False(stop.IsCompleted, "the stop did not wait");
            Assert.False(File.Exists(AccountPath), "the login was saved beside the held lock file");
        }
        await stop;

        // The daemon gives up on its own stop after six seconds.
        Assert.InRange(stopping.Elapsed, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5));
        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // A try that fails makes the wait for the next one longer. The daemon is neither stopped nor signed in again.
    [Theory(Timeout = 60_000)]
    [InlineData("folder")]
    [InlineData("disk")]
    [InlineData("key")]
    public async Task AnUnsavedLoginIsSavedOnceItsPlaceWorksAgainAsync(string broken)
    {
        if (OperatingSystem.IsWindows() || (broken == "disk" && !FullDisk.CanBeFilled))
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(clock);
        UserAccountStore login = Load();
        Break(broken);
        login.SetCredentialsFromToken(User, token);
        clock.Advance(TimeSpan.FromSeconds(5));
        string? afterAFailedTry = UserAccountStore.LoginSaveFailure;
        Repair(broken);
        Assert.Equal("login-not-saved", afterAFailedTry);

        clock.Advance(TimeSpan.FromSeconds(9));
        Assert.Equal("login-not-saved", UserAccountStore.LoginSaveFailure);
        Assert.False(File.Exists(AccountPath), "the next try came too early");
        clock.Advance(TimeSpan.FromSeconds(1));

        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // A status answer waits while a try runs, so a try ends at once when another container holds the lock file.
    [Fact(Timeout = 60_000)]
    public async Task TheTimerDoesNotWaitForTheLockFileAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(clock);
        SignInUnsaved(Load(), User, token);
        using (HoldLockFile())
        {
            Stopwatch tried = Stopwatch.StartNew();
            clock.Advance(TimeSpan.FromSeconds(5));
            Assert.True(tried.Elapsed < TimeSpan.FromSeconds(1), $"the try waited {tried.Elapsed}");
            Assert.Equal("login-not-saved", UserAccountStore.LoginSaveFailure);
            Assert.False(File.Exists(AccountPath), "the login was saved beside the held lock file");
        }

        clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // The folder works again each time, so only what happened meanwhile keeps the login out of the file.
    [Theory(Timeout = 60_000)]
    [InlineData("a log out")]
    [InlineData("a login another container saved")]
    [InlineData("the stop")]
    public async Task TheTimerBringsNoOtherLoginBackAsync(string meanwhile)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string newer = StoredLoginTests.Token(30);
        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(clock);
        SignInUnsaved(Load(), User, StoredLoginTests.Token(30));
        switch (meanwhile)
        {
            case "a log out":
                ConnectedDaemon.AssertSuccess(await daemon.SendAsync("logout").WaitAsync(ConnectedDaemon.Limit));
                break;
            case "a login another container saved":
                WritePlainLogin("other-user", newer);
                break;
            case "the stop":
                RefuseFolder();
                await daemon.Commands.StopAsync().WaitAsync(ConnectedDaemon.Limit);
                OpenFolder();
                break;
        }

        clock.Advance(TimeSpan.FromSeconds(5));
        clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(meanwhile == "a login another container saved" ? newer : null, RestartedLogin().AccessToken);
    }

    private static string LoginOf(Steam3Session session)
        => ((UserAccountStore)DaemonReliabilityTests.PrivateField(session, "_userAccountStore").GetValue(session)!).AccessToken;

    private static async Task<StatusData> StatusAsync(SocketCommandInterface commands) => Assert.IsType<StatusData>(
        (await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "status", Type = "status" })).Data);

    // The format the daemon wrote before it encrypted the file.
    private static void WritePlainLogin(string username, string token)
    {
        // Loaded without a file it has a session number and nothing else.
        File.Delete(AccountPath);
        UserAccountStore login = Load();
        login.CurrentUsername = username;
        login.AccessToken = token;
        using FileStream file = File.Create(AccountPath);
        ProtoBuf.Serializer.Serialize(file, login);
    }

    private void Break(string part)
    {
        switch (part)
        {
            case "folder":
                RefuseFolder();
                break;
            case "disk":
                _disk = new FullDisk();
                break;
            case "key":
                File.CreateSymbolicLink(KeyPath, Path.Combine(Path.GetDirectoryName(KeyPath)!, "missing-folder", "storage.key"));
                break;
            case "saved key":
                RefuseKey();
                break;
        }
    }

    private void Repair(string part)
    {
        switch (part)
        {
            case "folder":
                OpenFolder();
                break;
            case "disk":
                _disk!.MakeRoom();
                break;
            case "key":
                File.Delete(KeyPath);
                break;
            case "saved key":
                OpenKey();
                break;
        }
    }

    // A run over every game of an account that owns none.
    private static async Task<string> PrefillAsync(ConnectedDaemon daemon)
    {
        JsonElement status = await daemon.StatusAsync();
        JsonElement started = await daemon.SendAsync(new CommandRequest
        {
            Type = "prefill",
            Parameters = new()
            {
                ["protocolVersion"] = "2",
                ["daemonInstanceId"] = SavedLoginFileTests.Text(status, "daemonInstanceId")!,
                ["all"] = "true",
                ["cachedDepots"] = "[]"
            }
        }).WaitAsync(ConnectedDaemon.Limit);
        ConnectedDaemon.AssertSuccess(started);
        JsonElement ended = await daemon.WaitForStatusAsync(answer => answer.GetProperty("activeOperations").GetArrayLength() == 0);
        return ended.GetProperty("recentOperations")[0].GetProperty("state").GetString()!;
    }

    /// <summary>Puts the Config folder on a small disk in memory and fills that disk to its last byte.</summary>
    private sealed class FullDisk : IDisposable
    {
        private const string Disk = "/dev/shm";

        private static readonly string Config = Path.GetDirectoryName(AccountPath)!;

        private readonly string _folder = Path.Combine(Disk, $"steam-full-disk-{Guid.NewGuid():N}");
        private readonly string _filler;

        public FullDisk()
        {
            Directory.CreateDirectory(_folder);
            foreach (string file in Directory.GetFiles(Config))
            {
                File.Copy(file, Path.Combine(_folder, Path.GetFileName(file)));
            }
            // The end of the test puts the moved folder back, as it does for a refused one.
            Directory.Move(Config, Config + ".moved");
            Directory.CreateSymbolicLink(Config, _folder);
            _filler = _folder + ".filler";
            using FileStream filler = new(_filler, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 0);
            Assert.Throws<IOException>(() => Fill(filler));
        }

        private static void Fill(FileStream filler)
        {
            while (true)
            {
                filler.Write(new byte[4096]);
            }
        }

        // A container has 64 MB there, a whole computer several gigabytes.
        public static bool CanBeFilled => Directory.Exists(Disk) && new DriveInfo(Disk).AvailableFreeSpace < 256L * 1024 * 1024;

        public void MakeRoom() => File.Delete(_filler);

        public void Dispose()
        {
            MakeRoom();
            Directory.Delete(_folder, recursive: true);
        }
    }
}
