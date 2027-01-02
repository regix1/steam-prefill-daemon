using System.Text.Json;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;

namespace SteamPrefill.Test;

/// <summary>
/// Steam accepted a sign-in, and the container has no place to save its login. The person is signed in and can work, the
/// status says what is missing, and the login gets into the file later. What the file held before never signs in instead.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SignInKeptInMemoryTests : IDisposable
{
    private const string Person = "new-user";

    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;
    private static readonly string KeyPath = TokenStorageEncryption.KeyFilePath;

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private readonly string _token = StoredLoginTests.Token(30);
    private string? _broken;
    private Steam3Session? _session;

    public void Dispose()
    {
        Repair();
        _emptyConfig.Dispose();
    }

    // The place breaks after the sign-in has read the login file, while the person or Steam takes time to answer.
    [Theory(Timeout = 60_000)]
    [InlineData("login", "folder")]
    [InlineData("login", "key")]
    [InlineData("provide-auto-login", "folder")]
    [InlineData("provide-auto-login", "key")]
    public async Task AnAcceptedSignInWorksAndIsSavedAtTheStopAsync(string command, string broken)
    {
        if (OperatingSystem.IsWindows()) { return; }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using (ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow)))
        {
            JsonElement signedIn = await SignInAsync(daemon, steam, answered, command, broken);
            JsonElement status = await daemon.StatusAsync();
            string? run = await PrefillEverythingAsync(daemon, status);
            JsonElement afterTheRun = await daemon.StatusAsync();
            Repair();

            Assert.Equal("login-not-saved", SavedLoginFileTests.Text(signedIn, "reasonCode"));
            Assert.Null(SavedLoginFileTests.Text(signedIn, "errorCode"));
            Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
            Assert.Equal("login-not-saved", SavedLoginFileTests.Text(status, "loginSaveFailure"));
            Assert.Equal("completed", run);
            Assert.True(ConnectedDaemon.Flag(afterTheRun, "isLoggedIn"), afterTheRun.GetRawText());
            Assert.False(File.Exists(AccountPath));
        }

        UserAccountStore restarted = SharedLoginFolderTests.RestartedLogin();
        Assert.Equal((Person, _token), (restarted.CurrentUsername, restarted.AccessToken));
    }

    // The place works again while the daemon runs on. Nobody signs in or stops it, and the status names the login no more.
    [Theory(Timeout = 60_000)]
    [InlineData("login")]
    [InlineData("provide-auto-login")]
    public async Task TheWarningGoesOnceTheLoginIsSavedAsync(string command)
    {
        if (OperatingSystem.IsWindows()) { return; }

        var clock = new CacheStatusClock(DateTimeOffset.UtcNow);
        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(clock);
        await SignInAsync(daemon, steam, answered, command, "folder");
        JsonElement unsaved = await daemon.StatusAsync();
        Assert.Equal("login-not-saved", SavedLoginFileTests.Text(unsaved, "loginSaveFailure"));

        Repair();
        clock.Advance(TimeSpan.FromSeconds(5));

        JsonElement status = await daemon.StatusAsync();
        Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        Assert.Null(SavedLoginFileTests.Text(status, "loginSaveFailure"));
        Assert.Equal([_token], steam.Logons);
        UserAccountStore restarted = SharedLoginFolderTests.RestartedLogin();
        Assert.Equal((Person, _token), (restarted.CurrentUsername, restarted.AccessToken));
    }

    // The login is only in memory when the person signs out, so nothing may write it afterwards.
    [Fact(Timeout = 60_000)]
    public async Task ALogOutEndsASignInThatIsOnlyInMemoryAsync()
    {
        if (OperatingSystem.IsWindows()) { return; }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using (ConnectedDaemon daemon = await ConnectedDaemon.StartAsync())
        {
            await SignInAsync(daemon, steam, answered, "login", "folder");
            Repair();
            ConnectedDaemon.AssertSuccess(await daemon.SendAsync("logout").WaitAsync(ConnectedDaemon.Limit));

            JsonElement status = await daemon.StatusAsync();
            Assert.False(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
            Assert.Null(SavedLoginFileTests.Text(status, "loginSaveFailure"));
        }

        Assert.False(File.Exists(AccountPath), "the stop wrote the signed-out login");
        Assert.Null(SharedLoginFolderTests.RestartedLogin().AccessToken);
    }

    // The connection drops, and the manager signs the container in again. The new session has the login of the first one,
    // and saves it when there is a place by then.
    [Theory(Timeout = 60_000)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheNextSessionGoesOnWithTheLoginInMemoryAsync(bool thereIsAPlace)
    {
        if (OperatingSystem.IsWindows()) { return; }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow));
        await SignInAsync(daemon, steam, answered, "login", "folder");
        if (thereIsAPlace) { Repair(); }
        int asked = daemon.Questions.Length;
        DaemonReliabilityTests.PrivateField(_session!, "_isAuthenticated").SetValue(_session, false);
        var signedIn = (SteamPrefillApi)DaemonReliabilityTests.PrivateField(daemon.Commands, "_api").GetValue(daemon.Commands)!;
        DaemonReliabilityTests.RaiseAuthenticationLost(daemon.Commands, signedIn, null);
        JsonElement dropped = await daemon.StatusAsync();
        Assert.False(ConnectedDaemon.Flag(dropped, "isLoggedIn"), dropped.GetRawText());
        Assert.Equal("login-not-saved", SavedLoginFileTests.Text(dropped, "loginSaveFailure"));

        _ = AnswerSavedLoginAsync(daemon.Commands, steam);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        JsonElement status = await daemon.WaitForStatusAsync(answer => !ConnectedDaemon.Flag(answer, "isLoggingIn"));

        Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        Assert.Equal(asked, daemon.Questions.Length);
        Assert.Equal([_token, _token], steam.Logons);
        Assert.Equal(thereIsAPlace ? null : "login-not-saved", SavedLoginFileTests.Text(status, "loginSaveFailure"));
        Repair();
        Assert.Equal(thereIsAPlace, File.Exists(AccountPath));
        Assert.Equal(thereIsAPlace ? _token : null, SharedLoginFolderTests.RestartedLogin().AccessToken);
    }

    // Steam turns the next sign-in down. Only some answers mean that it no longer accepts the login; after the others the
    // daemon keeps the login in memory and says so in its message and in its status.
    [Theory(Timeout = 60_000)]
    [InlineData(EResult.RateLimitExceeded, true)]
    [InlineData(EResult.Busy, true)]
    [InlineData(EResult.Revoked, false)]
    public async Task ATryThatSteamTurnsDownNamesTheLoginOnlyWhileItIsKeptAsync(EResult answer, bool kept)
    {
        if (OperatingSystem.IsWindows()) { return; }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        EResult? turnedDown = null;
        await using var steam = new SteamOnThisMachine
        {
            RefreshToken = _token,
            CheckLogonAsync = () => turnedDown is { } result ? Task.FromResult(result) : answered.Task
        };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow));
        await SignInAsync(daemon, steam, answered, "login", "folder");
        DaemonReliabilityTests.PrivateField(_session!, "_isAuthenticated").SetValue(_session, false);
        var signedIn = (SteamPrefillApi)DaemonReliabilityTests.PrivateField(daemon.Commands, "_api").GetValue(daemon.Commands)!;
        DaemonReliabilityTests.RaiseAuthenticationLost(daemon.Commands, signedIn, null);
        await ConcurrentPrefillTests.WaitUntilAsync(() => daemon.AuthStates.Length == 2);

        turnedDown = answer;
        _ = AnswerSavedLoginAsync(daemon.Commands, steam);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await ConcurrentPrefillTests.WaitUntilAsync(() => daemon.AuthStates.Length == 3);
        JsonElement status = await daemon.StatusAsync();

        Assert.Equal("login-not-saved", SavedLoginFileTests.Text(daemon.AuthStates[1], "loginSaveFailure"));
        Assert.Equal("login-failed", SavedLoginFileTests.Text(daemon.AuthStates[2], "errorCode"));
        Assert.Equal(kept ? "login-not-saved" : null, SavedLoginFileTests.Text(daemon.AuthStates[2], "loginSaveFailure"));
        Assert.False(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        Assert.Equal(kept ? "login-not-saved" : null, SavedLoginFileTests.Text(status, "loginSaveFailure"));
    }

    // The file holds an earlier login. A refused key still allows the delete of the file, and a refused folder does not.
    // Steam makes no difference between upper and lower case in a name.
    [Theory(Timeout = 60_000)]
    [InlineData("earlier-user", "saved key", "login-not-saved", false)]
    [InlineData("earlier-user", "folder", "earlier-login-kept", true)]
    [InlineData(Person, "saved key", "login-not-saved", true)]
    [InlineData(Person, "folder", "login-not-saved", true)]
    [InlineData("New-USER", "saved key", "login-not-saved", true)]
    [InlineData("New-USER", "folder", "login-not-saved", true)]
    public async Task OnlyTheLoginOfAnotherAccountIsDeletedAsync(string inTheFile, string refused, string failure, bool stays)
    {
        if (OperatingSystem.IsWindows()) { return; }

        // Without an encrypted text, so its account can be told while the key is refused.
        TokenStorageEncryption.Encrypt("makes the key");
        string earlier = StoredLoginTests.Token(30);
        UserAccountStore login = Load();
        login.CurrentUsername = inTheFile;
        login.AccessToken = earlier;
        using (FileStream file = File.Create(AccountPath)) { ProtoBuf.Serializer.Serialize(file, login); }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync(new CacheStatusClock(DateTimeOffset.UtcNow));
        if (refused == "saved key") { Break(refused); }
        await SignInAsync(daemon, steam, answered, "provide-auto-login", refused == "saved key" ? null : refused);
        JsonElement status = await daemon.StatusAsync();
        Repair();

        Assert.Equal(failure, SavedLoginFileTests.Text(status, "loginSaveFailure"));
        UserAccountStore restarted = SharedLoginFolderTests.RestartedLogin();
        Assert.Equal(stays ? (inTheFile, earlier) : (null, null), (restarted.CurrentUsername, restarted.AccessToken));
    }

    // Passes with the released daemon too: a person who cancels is not signed in, with or without a place for the login. The
    // daemon can still name the login that Steam sent after the cancel. LANCache Manager ignores that after a cancel.
    [Fact(Timeout = 60_000)]
    public async Task ACancelStillEndsASignInWithoutAPlaceForItsLoginAsync()
    {
        if (OperatingSystem.IsWindows()) { return; }

        var answered = new TaskCompletionSource<EResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var steam = new SteamOnThisMachine { RefreshToken = _token, CheckLogonAsync = () => answered.Task };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        _ = steam.AnswerNextSignIn(daemon.Commands);
        JsonElement code = await daemon.LogInAsync(Person);
        Break("folder");
        ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(code, "ABCDE"));
        await ConcurrentPrefillTests.WaitUntilAsync(() => !steam.Logons.IsEmpty || daemon.AuthStates.Length > 0);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("cancel-login").WaitAsync(ConnectedDaemon.Limit));
        answered.SetResult(EResult.OK);
        Repair();

        JsonElement status = await daemon.StatusAsync();
        Assert.False(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        Assert.DoesNotContain(daemon.AuthStates, state => SavedLoginFileTests.Text(state, "state") == "logged-in");
    }

    /// <summary>
    /// Answers the next sign-in of the daemon when it has a login already. It asks nobody, so its log-on can be sent before
    /// <see cref="SteamOnThisMachine"/> has begun to look for one.
    /// </summary>
    internal static async Task<Steam3Session> AnswerSavedLoginAsync(SocketCommandInterface commands, SteamOnThisMachine steam)
    {
        Steam3Session session = await StoredLoginTests.ConnectWithoutSteam(commands);
        await ConcurrentPrefillTests.WaitUntilAsync(() => (bool)DaemonReliabilityTests.PrivateField(session, "_logonRequested").GetValue(session)!);
        var store = (UserAccountStore)DaemonReliabilityTests.PrivateField(session, "_userAccountStore").GetValue(session)!;
        steam.Logons.Enqueue(store.AccessToken!);
        EResult result = await steam.CheckLogonAsync();
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        AtomicCredentialAndCellIdWriteTests.PostLoggedOnCellId(client, 1, result);
        if (result == EResult.OK)
        {
            var licenses = (TaskCompletionSource<bool>)DaemonReliabilityTests.PrivateField(session, "_licenses").GetValue(session)!;
            licenses.TrySetResult(true);
        }
        return session;
    }

    // Signs in through the socket and returns the message that ends the sign-in. Without a part to break, the place for
    // the login is broken already.
    private async Task<JsonElement> SignInAsync(
        ConnectedDaemon daemon, SteamOnThisMachine steam, TaskCompletionSource<EResult> answered, string command, string? part)
    {
        Task<Steam3Session> connected = command == "login" ? steam.AnswerNextSignIn(daemon.Commands) : AnswerSavedLoginAsync(daemon.Commands, steam);
        if (command == "login")
        {
            JsonElement code = await daemon.LogInAsync(Person);
            Break(part);
            ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(code, "ABCDE"));
        }
        else
        {
            // Answered when the sign-in is over.
            _ = daemon.SignInAsync(command, Person, _token);
            await ConcurrentPrefillTests.WaitUntilAsync(() => !steam.Logons.IsEmpty || daemon.AuthStates.Length > 0);
            Break(part);
        }
        answered.SetResult(EResult.OK);
        await ConcurrentPrefillTests.WaitUntilAsync(() => daemon.AuthStates.Length > 0);
        JsonElement ended = daemon.AuthStates[0];
        Assert.True(SavedLoginFileTests.Text(ended, "state") == "logged-in", $"Steam accepted the sign-in, and the daemon answered {ended.GetRawText()}");
        _session = await connected;
        return ended;
    }

    // The account owns no game, so the run has nothing to download. Returns the state it ended with.
    private static async Task<string?> PrefillEverythingAsync(ConnectedDaemon daemon, JsonElement status)
    {
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync(new CommandRequest
        {
            Type = "prefill",
            Parameters = new()
            {
                ["protocolVersion"] = "2",
                ["daemonInstanceId"] = SavedLoginFileTests.Text(status, "daemonInstanceId")!,
                ["all"] = "true",
                ["cachedDepots"] = "[]"
            }
        }).WaitAsync(ConnectedDaemon.Limit));
        JsonElement ended = await daemon.WaitForStatusAsync(answer => answer.GetProperty("activeOperations").GetArrayLength() == 0);
        return SavedLoginFileTests.Text(ended.GetProperty("recentOperations")[0], "state");
    }

    private void Break(string? part)
    {
        switch (part)
        {
            case null:
                return;
            case "folder":
                RefuseFolder();
                break;
            case "key":
                // The key file can be neither found nor made.
                File.Delete(KeyPath);
                File.CreateSymbolicLink(KeyPath, Path.Combine(Path.GetDirectoryName(KeyPath)!, "no-such-folder", "storage.key"));
                break;
            case "saved key":
                RefuseKey();
                break;
        }
        _broken = part;
    }

    private void Repair()
    {
        string? part = _broken;
        _broken = null;
        switch (part)
        {
            case "folder":
                OpenFolder();
                break;
            case "key":
                File.Delete(KeyPath);
                break;
            case "saved key":
                OpenKey();
                break;
        }
    }
}
