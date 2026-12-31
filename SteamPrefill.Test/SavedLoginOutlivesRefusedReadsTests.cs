using SteamPrefill.Api;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A Config folder or a key file the daemon cannot read for a moment is not a missing login or a broken key. Once it
/// can be read again, the saved Steam login must still be there, and a new sign-in must not have replaced it.
///
/// A refused path is a link to itself: every open of it fails with "too many levels of symbolic links". Creating a link
/// needs no privilege off Windows, and the daemon ships on Linux.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SavedLoginOutlivesRefusedReadsTests : IDisposable
{
    private const string SavedUser = "saved-user";

    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;
    private static readonly string KeyPath = TokenStorageEncryption.KeyFilePath;
    private static readonly string Folder = Path.GetDirectoryName(AccountPath)!;
    private static readonly string OriginalFolder = Folder + ".original";

    public SavedLoginOutlivesRefusedReadsTests()
    {
        Directory.Move(Folder, OriginalFolder);
        Directory.CreateDirectory(Folder);
    }

    public void Dispose()
    {
        UserAccountStore.ForgetLoginInMemory();
        // A test that failed can leave the folder refused, which would fail every test after it.
        if (new DirectoryInfo(Folder).LinkTarget is not null)
        {
            OpenFolder();
        }
        Directory.Delete(Folder, recursive: true);
        Directory.Move(OriginalFolder, Folder);
    }

    [Fact]
    public void AConfigFolderRefusedAtASignInKeepsTheSavedLogin()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // A new install has no file, or no folder, and starts without a login.
        Assert.Null(Load().CurrentUsername);
        Directory.Delete(Folder, recursive: true);
        Assert.Null(Load().CurrentUsername);
        Directory.CreateDirectory(Folder);

        CheckBothOrders("the Config folder", RefuseFolder, OpenFolder);
    }

    [Fact]
    public void AKeyFileRefusedAtASignInKeepsTheSavedLogin()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        CheckBothOrders("the key file", RefuseKey, OpenKey);
    }

    // LANCache Manager signs the daemon in with the login it holds. When the daemon cannot read its own saved login at
    // that moment, the command fails, and the person must still be able to press Log in afterwards.
    [Fact(Timeout = 60_000)]
    public async Task AConfigFolderRefusedAtASignInTheManagerSendsLeavesLogInUsableAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // The expired token makes Log in ask for the account name, which happens before anything connects to Steam.
        Load().SetCredentialsFromToken(SavedUser, StoredLoginTests.Token(-1));
        byte[] saved = File.ReadAllBytes(AccountPath);

        using var commands = new SocketCommandInterface(0);
        CommandRequest managerSignIn = await SignInWhileARunDrainsTests.SignInRequestAsync(commands, "provide-auto-login");
        CommandResponse refused;
        try
        {
            RefuseFolder();
            refused = await ConcurrentPrefillTests.InvokeAsync(commands, managerSignIn).WaitAsync(TimeSpan.FromSeconds(20));
        }
        finally
        {
            OpenFolder();
        }
        Assert.False(refused.Success);
        Assert.True(saved.AsSpan().SequenceEqual(File.ReadAllBytes(AccountPath)),
            "the sign-in the manager sent changed the saved account file while the Config folder was refused");

        CommandResponse login = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "log-in", Type = "login" });
        var auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
        _ = await Record.ExceptionAsync(() => ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null));

        Assert.True(login.Success && auth.CurrentChallengeId is not null,
            $"Log in answered '{login.Message ?? login.Error}' after the Config folder opened again, but no new sign-in started: "
            + "the daemon never asked for the account name, because it still counts the failed sign-in as running");
        Assert.True(saved.AsSpan().SequenceEqual(File.ReadAllBytes(AccountPath)),
            "Log in changed the saved account file before the person entered anything");
    }

    [Fact]
    public void AKeyFileWithBrokenContentIsReplaced()
    {
        SaveLogin();
        File.WriteAllText(KeyPath, "not a key");

        UserAccountStore session = Load();
        Assert.Null(session.CurrentUsername);
        SignIn(session);

        Assert.Equal("new-user", Load().CurrentUsername);
        Assert.Equal(32, Convert.FromBase64String(File.ReadAllText(KeyPath)).Length);
    }

    // The new sign-in ends while the path is still refused, or after it can be read again.
    private static void CheckBothOrders(string refused, Action refuse, Action open)
    {
        var wrong = new List<string>();
        foreach (bool endsWhileRefused in new[] { true, false })
        {
            SaveLogin();
            UserAccountStore? session = null;
            try
            {
                refuse();
                _ = Record.Exception(() => session = Load());
                if (endsWhileRefused)
                {
                    SignIn(session);
                }
            }
            finally
            {
                open();
            }
            if (!endsWhileRefused)
            {
                SignIn(session);
            }

            UserAccountStore kept = Load();
            if (kept.CurrentUsername != SavedUser || kept.AccessToken != "saved-token")
            {
                wrong.Add($"{refused} can be read again (the new sign-in ended while it was refused: {endsWhileRefused}), "
                    + $"but the saved login of '{SavedUser}' is gone: the daemon now reads '{kept.CurrentUsername ?? "no login"}'");
            }
        }

        Assert.True(wrong.Count == 0, string.Join("; ", wrong));
    }

    // The daemon always hands its own save step to the store.
    internal static UserAccountStore Load() => UserAccountStore.LoadFromFile(save => save());

    private static void SaveLogin() => Load().SetCredentialsFromToken(SavedUser, "saved-token");

    // Only a session without a login asks the person for one.
    private static void SignIn(UserAccountStore? session)
    {
        if (session is { CurrentUsername: null })
        {
            _ = Record.Exception(() => session.SetCredentialsFromToken("new-user", "new-token"));
        }
    }

    internal static void RefuseFolder()
    {
        Directory.Move(Folder, Folder + ".moved");
        Directory.CreateSymbolicLink(Folder, Folder);
        AssertRefused(AccountPath);
    }

    internal static void OpenFolder()
    {
        File.Delete(Folder);
        Directory.Move(Folder + ".moved", Folder);
    }

    internal static void RefuseKey() => RefuseFile(KeyPath);

    // A link to itself stands in the file's place, and the real file beside it.
    internal static void RefuseFile(string path)
    {
        File.Move(path, path + ".moved");
        File.CreateSymbolicLink(path, path);
        AssertRefused(path);
    }

    // The link stands for the key file, so a daemon that deleted the link deleted the key.
    internal static void OpenKey()
    {
        if (new FileInfo(KeyPath).LinkTarget is null)
        {
            File.Delete(KeyPath + ".moved");
            return;
        }
        File.Delete(KeyPath);
        File.Move(KeyPath + ".moved", KeyPath);
    }

    private static void AssertRefused(string path)
    {
        Exception? refusal = Record.Exception(() => File.ReadAllText(path));
        Assert.False(refusal is null or FileNotFoundException or DirectoryNotFoundException,
            $"{path} reads as present or missing instead of refused ({refusal?.GetType().Name}), so this case proves nothing");
    }
}
