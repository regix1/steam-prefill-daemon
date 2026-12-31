using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// What happens to the login a container saved when another login is sent or typed, when its file is damaged, and when
/// it cannot be deleted. Every test starts with an empty Config folder and never connects to Steam.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class StoredLoginTests : IDisposable
{
    private const string SavedUser = "saved-user";
    private const string OtherUser = "other-user";

    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;
    private static readonly string CellIdPath = AppConfig.CachedCellIdPath;

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private readonly string? _originalCellId = File.Exists(CellIdPath) ? File.ReadAllText(CellIdPath) : null;

    public void Dispose()
    {
        _emptyConfig.Dispose();
        LogoutClearsStorageKeyTests.RestoreOrDelete(CellIdPath, _originalCellId != null, _originalCellId);
    }

    // The login LANCache Manager sends belongs to another account. Only a login Steam takes may replace the saved one.
    [Theory(Timeout = 60_000)]
    [InlineData(null)]
    [InlineData(EResult.Revoked)]
    [InlineData(EResult.OK)]
    public async Task ASentLoginReplacesTheSavedOneOnlyWhenSteamTakesItAsync(EResult? steamAnswer)
    {
        SaveLogin(SavedUser, Token(30));
        string? prompted = null;

        using (var commands = new SocketCommandInterface(0))
        {
            Task<Steam3Session> connected = ConnectWithoutSteam(commands);
            var auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
            // A login that ran out needs no answer from Steam.
            CommandRequest request = await SignInWhileARunDrainsTests.SignInRequestAsync(commands, "provide-auto-login",
                OtherUser, Token(steamAnswer is null ? -1 : 30));
            Task<CommandResponse> sent = ConcurrentPrefillTests.InvokeAsync(commands, request);

            if (steamAnswer is null)
            {
                await ConcurrentPrefillTests.WaitUntilAsync(() => sent.IsCompleted || auth.CurrentChallengeId is not null);
                prompted = auth.CurrentChallengeId;
            }
            else
            {
                Steam3Session session = await connected.WaitAsync(TimeSpan.FromSeconds(10));
                await ConcurrentPrefillTests.WaitUntilAsync(
                    () => (bool)DaemonReliabilityTests.PrivateField(session, "_logonRequested").GetValue(session)!);
                var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
                AtomicCredentialAndCellIdWriteTests.PostLoggedOnCellId(client, 4211, steamAnswer.Value);
                if (steamAnswer == EResult.OK)
                {
                    // The sign-in goes on to wait for the license list, which nobody sends here.
                    _ = await Record.ExceptionAsync(() => ConcurrentPrefillTests.WaitUntilAsync(
                        () => SavedLoginOutlivesRefusedReadsTests.Load().CurrentUsername == OtherUser));
                }
                else
                {
                    await sent.WaitAsync(TimeSpan.FromSeconds(10));
                }
            }

            await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "cancel", Type = "cancel-login" });
            CommandResponse reply = await sent.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.False(reply.Success);
        }

        UserAccountStore stored = SavedLoginOutlivesRefusedReadsTests.Load();
        string expected = steamAnswer == EResult.OK ? OtherUser : SavedUser;
        string answer = steamAnswer?.ToString() ?? "none, the sent login had run out";
        Assert.True(stored.CurrentUsername == expected && stored.AccessTokenIsValid(),
            $"Steam's answer to the login of '{OtherUser}': {answer}. The container should now hold a usable login of "
            + $"'{expected}', but it holds '{stored.CurrentUsername}', usable: {stored.AccessTokenIsValid()}");
        Assert.True(prompted is null, "a sent login that had run out opened a prompt that nobody sees");
    }

    [Theory(Timeout = 60_000)]
    [InlineData("ran out")]
    [InlineData("was refused")]
    public async Task LogInAsksForTheAccountNameOnceTheSavedLoginIsUselessAsync(string ending)
    {
        SaveLogin(SavedUser, Token(30));
        UserAccountStore usable = SavedLoginOutlivesRefusedReadsTests.Load();
        usable.AuthProvider = new StaticAuthProvider(OtherUser, "password");
        Assert.Equal(SavedUser, await usable.GetUsernameAsync(new TestConsole()));

        // A refused login keeps its name and loses its token.
        SaveLogin(SavedUser, ending == "ran out" ? Token(-1) : null);
        using (var commands = new SocketCommandInterface(0))
        {
            Queue<(string Type, string Id)> challenges = RecordChallenges(commands);
            var auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
            CommandResponse login = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "login", Type = "login" });
            Assert.True(login.Success, login.Error);

            string? name = await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "username");
            Assert.True(name is not null,
                $"the saved login of '{SavedUser}' {ending}, and Log in never asked for the account name, "
                + "so a person who types another account signs in under the saved name");
            Assert.True(auth.ReceiveCredential(PhoneApprovalCodeTests.EncryptForCurrentChallenge(name!, OtherUser)));
            Assert.NotNull(await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "password"));
            var api = (SteamPrefillApi)DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands)!;
            Assert.Equal(OtherUser, api.Username);
            await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "cancel", Type = "cancel-login" });
        }

        Assert.Equal(SavedUser, SavedLoginOutlivesRefusedReadsTests.Load().CurrentUsername);
    }

    // A container stopped during a save can leave the first part of its login file, in either of the two formats.
    [Theory(Timeout = 60_000)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACutOffLoginFileStillLetsAPersonSignInAsync(bool encrypted)
    {
        SaveLogin(SavedUser, Token(30));
        byte[] whole = encrypted ? File.ReadAllBytes(AccountPath) : PlainAccount();
        var failed = new List<string>();
        for (int length = 0; length < whole.Length; length++)
        {
            File.WriteAllBytes(AccountPath, whole[..length]);
            Exception? failure = Record.Exception(() =>
            {
                UserAccountStore session = SavedLoginOutlivesRefusedReadsTests.Load();
                Assert.Null(session.AccessToken);
                session.CurrentUsername = OtherUser;
                session.AccessToken = "new-token";
                session.Save();
                Assert.Equal(OtherUser, SavedLoginOutlivesRefusedReadsTests.Load().CurrentUsername);
            });
            if (failure is not null)
            {
                failed.Add($"{length} bytes: {failure.GetType().Name}");
            }
        }
        Assert.True(failed.Count == 0,
            $"{failed.Count} of {whole.Length} cut-off login files (encrypted: {encrypted}) end the sign-in before its first "
            + $"question, for example {string.Join(", ", failed.Take(3))}");

        File.WriteAllBytes(AccountPath, whole[..^1]);
        using var commands = new SocketCommandInterface(0);
        Queue<(string Type, string Id)> challenges = RecordChallenges(commands);
        await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "login", Type = "login" });
        Assert.NotNull(await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "username"));
    }

    [Fact(Timeout = 60_000)]
    public async Task LogOutFailsWhileTheSavedLoginCannotBeDeletedAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        SaveLogin(SavedUser, Token(30));
        using var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using SteamPrefillApi api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
        var logout = new CommandRequest { Id = "logout", Type = "logout" };

        CommandResponse refused;
        try
        {
            SavedLoginOutlivesRefusedReadsTests.RefuseFolder();
            refused = await ConcurrentPrefillTests.InvokeAsync(commands, logout);
        }
        finally
        {
            SavedLoginOutlivesRefusedReadsTests.OpenFolder();
        }

        Assert.Equal(SavedUser, SavedLoginOutlivesRefusedReadsTests.Load().CurrentUsername);
        Assert.False(refused.Success,
            $"Log out answered '{refused.Message}', but the login of '{SavedUser}' is still on the disk and signs in again");
        CommandResponse status = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "status", Type = "status" });
        Assert.True(Assert.IsType<StatusData>(status.Data).IsLoggedIn, "a log out that failed signed the container out");

        CommandResponse deleted = await ConcurrentPrefillTests.InvokeAsync(commands, logout);
        Assert.True(deleted.Success, deleted.Error);
        Assert.False(File.Exists(AccountPath));

        // Nothing saved, with or without the folder, is no failure.
        Assert.True((await ConcurrentPrefillTests.InvokeAsync(commands, logout)).Success);
        string folder = Path.GetDirectoryName(AccountPath)!;
        Directory.Delete(folder, recursive: true);
        CommandResponse withoutFolder = await ConcurrentPrefillTests.InvokeAsync(commands, logout);
        Directory.CreateDirectory(folder);
        Assert.True(withoutFolder.Success, withoutFolder.Error);
    }

    // Each token has an id, because two that run out in the same second would else be the same login.
    internal static string Token(int days)
        => new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(
            claims: [new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())], expires: DateTime.UtcNow.AddDays(days)));

    private static void SaveLogin(string username, string? token)
    {
        UserAccountStore store = SavedLoginOutlivesRefusedReadsTests.Load();
        store.CurrentUsername = username;
        store.AccessToken = token!;
        store.Save();
    }

    // The format the daemon wrote before it encrypted the file.
    private static byte[] PlainAccount()
    {
        using var stream = new MemoryStream();
        ProtoBuf.Serializer.Serialize(stream, SavedLoginOutlivesRefusedReadsTests.Load());
        return stream.ToArray();
    }

    internal static Queue<(string Type, string Id)> RecordChallenges(SocketCommandInterface commands)
    {
        var progress = new CallbackProgress();
        Queue<(string Type, string Id)> challenges = PhoneApprovalCodeTests.RecordChallenges(progress);
        object auth = DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
        DaemonReliabilityTests.PrivateField(auth, "_progress").SetValue(auth, progress);
        return challenges;
    }

    // The sign-in writes a log line after it built its session and before it connects. The session is marked as
    // connected inside that line, so the sign-in goes straight to its log-on and no connection is opened.
    internal static Task<Steam3Session> ConnectWithoutSteam(SocketCommandInterface commands)
    {
        var connected = new TaskCompletionSource<Steam3Session>(TaskCreationOptions.RunContinuationsAsynchronously);
        // The session of an earlier sign-in is still there until the next one begins.
        object? earlier = DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands);
        var progress = new SocketCommandInterface.SocketProgress(logWriter: _ =>
        {
            if (connected.Task.IsCompleted
                || DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands) is not SteamPrefillApi api
                || ReferenceEquals(api, earlier)
                || DaemonReliabilityTests.PrivateField(api, "_steamManager").GetValue(api) is not SteamManager manager)
            {
                return;
            }
            var session = (Steam3Session)DaemonReliabilityTests.PrivateField(manager, "_steam3").GetValue(manager)!;
            AppSteamLeavesOutTests.SetConnected((SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!);
            connected.TrySetResult(session);
        });
        DaemonReliabilityTests.PrivateField(commands, "_progress").SetValue(commands, progress);
        return connected.Task;
    }
}
