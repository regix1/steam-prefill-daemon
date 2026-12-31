using System.Diagnostics;
using System.Text;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;

namespace SteamPrefill.Test;

/// <summary>
/// Two containers with one login folder. What one of them saved or signed out counts for the other one, and the lock file
/// beside the login file keeps their writes apart. Every test starts with an empty Config folder.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SharedLoginFolderTests : IDisposable
{
    private const string User = "saved-user";

    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;
    private static readonly string LockPath = AccountPath + ".lock";

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    [Fact(Timeout = 60_000)]
    public async Task ALoginSavedByTheOtherContainerOutlivesTheRefusalOfTheEarlierOneAsync()
    {
        string earlier = StoredLoginTests.Token(30);
        string newer = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"));

        Load().SetCredentialsFromToken(User, newer);
        Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.Revoked);

        Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure);
        Assert.Equal(newer, Load().AccessToken);
    }

    // The sign-in of one container and the refusal in the other wait for the same lock file, and either can get it first.
    [Fact(Timeout = 60_000)]
    public async Task ASignInSavedBesideARefusalStaysInTheFileAsync()
    {
        for (int run = 0; run < 20; run++)
        {
            string refused = StoredLoginTests.Token(30);
            string newer = StoredLoginTests.Token(30);
            Load().SetCredentialsFromToken(User, refused);
            UserAccountStore signIn = Load();
            UserAccountStore other = Load();
            Task saving;
            Task erasing;
            using (UserAccountStore.LockLoginFile(wait: true))
            {
                saving = Task.Run(() => signIn.SetCredentialsFromToken(User, newer));
                erasing = Task.Run(other.EraseRefusedLogin);
                await Task.Delay(50);
                Assert.False(saving.IsCompleted, "the sign-in did not wait for the lock file");
                Assert.False(erasing.IsCompleted, "the refusal did not wait for the lock file");
            }
            await Task.WhenAll(saving, erasing);

            Assert.Equal(newer, Load().AccessToken);
            Assert.Null(UserAccountStore.LoginSaveFailure);
        }
    }

    [Fact]
    public void ARefusedLoginThatIsStillInTheFileIsErasedAndKeepsItsName()
    {
        Load().SetCredentialsFromToken(User, StoredLoginTests.Token(30));

        Load().EraseRefusedLogin();

        UserAccountStore left = RestartedLogin();
        Assert.Equal(User, left.CurrentUsername);
        Assert.Null(left.AccessToken);
    }

    [Fact]
    public void AReplaceThatMayNotHappenLeavesTheOldFileAndNothingElse()
    {
        string path = Path.Combine(Path.GetDirectoryName(AccountPath)!, "asked.txt");
        Assert.True(OwnerOnlyFile.Replace(path, "old"));

        Assert.False(OwnerOnlyFile.Replace(path, "new", () => false));

        Assert.Equal("old", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(Path.GetDirectoryName(AccountPath)!));
        Assert.True(OwnerOnlyFile.Replace(path, "new", () => true));
        Assert.Equal("new", File.ReadAllText(path));
    }

    [Fact(Timeout = 60_000)]
    public async Task ALogOutFinishesAlthoughAnotherContainerHoldsTheLockFileAsync()
    {
        Load().SetCredentialsFromToken(User, StoredLoginTests.Token(30));
        using var commands = new SocketCommandInterface(0);
        using (HoldLockFile())
        {
            Stopwatch waited = Stopwatch.StartNew();
            CommandResponse loggedOut = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "logout", Type = "logout" })
                .WaitAsync(TimeSpan.FromSeconds(10));

            Assert.True(loggedOut.Success, loggedOut.Error);
            // It asks for the lock first, because the holder can be about to put a login in the file's place.
            Assert.True(waited.Elapsed >= UserAccountStore.LoginFileLockWait, "the log out did not ask for the lock file");
            Assert.False(File.Exists(AccountPath));
        }
        Assert.True(File.Exists(LockPath), "the log out deleted the lock file");
    }

    [Fact]
    public void ASignInIsSavedAlthoughAnotherContainerHoldsTheLockFile()
    {
        string token = StoredLoginTests.Token(30);
        using (HoldLockFile())
        {
            Load().SetCredentialsFromToken(User, token);

            Assert.Equal(token, Load().AccessToken);
        }
        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.True(File.Exists(LockPath));
    }

    // Only the error of a file that another process holds ends by itself.
    [Fact]
    public void AFolderThatRefusesTheLockFileIsNotWaitedFor()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using (HoldLockFile())
        {
            Assert.Equal(11, Assert.Throws<IOException>(() => UserAccountStore.LockLoginFile(wait: false)).HResult);
        }
        RefuseFolder();
        Stopwatch tried = Stopwatch.StartNew();
        IOException refused = Assert.ThrowsAny<IOException>(() => UserAccountStore.LockLoginFile(wait: true));
        tried.Stop();
        OpenFolder();

        Assert.True(tried.Elapsed < TimeSpan.FromSeconds(1), $"the open waited {tried.Elapsed}");
        Assert.Contains(LockPath, refused.Message, StringComparison.Ordinal);
    }

    // Root may open every file, so this needs an ordinary user.
    [Fact]
    public void ARefusedLoginIsErasedAlthoughAnotherUserMadeTheLockFile()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            return;
        }

        Load().SetCredentialsFromToken(User, StoredLoginTests.Token(30));
        File.SetUnixFileMode(LockPath, UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        Assert.Throws<UnauthorizedAccessException>(() => File.OpenWrite(LockPath));

        Load().EraseRefusedLogin();

        Assert.Null(RestartedLogin().AccessToken);
        // The handle that only reads still keeps everybody else out.
        using FileStream held = new(LockPath, FileMode.Open, FileAccess.Read, FileShare.None);
        Assert.Throws<IOException>(() => new FileStream(LockPath, FileMode.Open, FileAccess.Read, FileShare.None));
    }

    public enum NextTry
    {
        ALaterLogon,
        TheStop
    }

    // The file is damaged before the sign-in reads it, or after.
    [Theory(Timeout = 60_000)]
    [InlineData(true, NextTry.ALaterLogon)]
    [InlineData(true, NextTry.TheStop)]
    [InlineData(false, NextTry.ALaterLogon)]
    [InlineData(false, NextTry.TheStop)]
    public async Task AnUnsavedSignInIsSavedOverADamagedFileAsync(bool damagedBefore, NextTry next)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        Load().SetCredentialsFromToken(User, StoredLoginTests.Token(30));
        if (damagedBefore)
        {
            File.WriteAllText(AccountPath, "cut off");
        }
        string token = StoredLoginTests.Token(30);
        SignInUnsaved(Load(), User, token);
        if (!damagedBefore)
        {
            File.WriteAllText(AccountPath, "cut off");
        }

        await TryAgainAsync(next);

        Assert.Null(UserAccountStore.LoginSaveFailure);
        Assert.Equal(token, RestartedLogin().AccessToken);
    }

    // A damaged file that can be read again, because its key came back or the file itself.
    [Theory(Timeout = 60_000)]
    [InlineData("key", NextTry.ALaterLogon)]
    [InlineData("key", NextTry.TheStop)]
    [InlineData("file", NextTry.ALaterLogon)]
    [InlineData("file", NextTry.TheStop)]
    public async Task AFileThatCanBeReadAgainDoesNotKeepASignInFromBeingSavedAsync(string damaged, NextTry next)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string earlier = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        string path = damaged == "key" ? TokenStorageEncryption.KeyFilePath : AccountPath;
        string whole = File.ReadAllText(path);
        File.WriteAllText(path, damaged == "key" ? System.Convert.ToBase64String(new byte[32]) : "cut off");
        UserAccountStore session = Load();
        Assert.Null(session.AccessToken);
        string token = StoredLoginTests.Token(30);
        SignInUnsaved(session, "new-user", token);
        File.WriteAllText(path, whole);

        await TryAgainAsync(next);

        // With its key back the file is the one the sign-in found. A file with other content came from somebody else.
        Assert.Equal(damaged == "key", UserAccountStore.LoginSaveFailure is null);
        Assert.Equal(token, Load().AccessToken);
        Assert.Equal(damaged == "key" ? token : earlier, RestartedLogin().AccessToken);
    }

    // The bytes a released version wrote, and the same bytes read back from what this version writes.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ALoginFileLoadsInThisVersionAndInTheReleasedOne(bool encrypted)
    {
        string token = StoredLoginTests.Token(30);
        byte[] name = Encoding.UTF8.GetBytes(User);
        byte[] login = Encoding.UTF8.GetBytes(token);
        // Protobuf: the name is field 3, the session number field 4 and the login field 5. A length under 128 is one byte.
        byte[] released = [0x1A, (byte)name.Length, .. name, 0x20, 0x07, 0x2A, (byte)login.Length, .. login];
        if (encrypted)
        {
            File.WriteAllText(AccountPath, TokenStorageEncryption.Encrypt(System.Convert.ToBase64String(released)));
        }
        else
        {
            File.WriteAllBytes(AccountPath, released);
        }

        UserAccountStore loaded = Load();
        Assert.Equal((User, 7u, token), (loaded.CurrentUsername, loaded.SessionId!.Value, loaded.AccessToken));
        loaded.Save();

        Assert.Equal(System.Convert.ToHexString(released), System.Convert.ToHexString(System.Convert.FromBase64String(TokenStorageEncryption.Decrypt(File.ReadAllText(AccountPath)))));
    }

    internal static FileStream HoldLockFile() => new(LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    /// <summary>Signs in while the folder refuses everything, so the login stays in memory.</summary>
    internal static void SignInUnsaved(UserAccountStore session, string username, string token)
    {
        RefuseFolder();
        try
        {
            session.SetCredentialsFromToken(username, token);
        }
        finally
        {
            OpenFolder();
        }
        Assert.NotNull(UserAccountStore.LoginSaveFailure);
    }

    internal static async Task TryAgainAsync(NextTry next)
    {
        if (next == NextTry.TheStop)
        {
            using var commands = new SocketCommandInterface(0);
            await commands.StopAsync();
            return;
        }
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"), save => save());
        Assert.Null(await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.OK));
    }

    /// <summary>The login a new process starts with.</summary>
    internal static UserAccountStore RestartedLogin()
    {
        UserAccountStore.ForgetLoginInMemory();
        return Load();
    }
}
