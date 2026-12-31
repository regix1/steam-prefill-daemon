using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// The file with the saved login when its disk refuses a delete or left it full of zero bytes. Every test starts with an
/// empty Config folder.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SavedLoginFileTests : IDisposable
{
    private static readonly string AccountPath = AppConfig.AccountSettingsStorePath;

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    // The folder in the file's place makes the delete itself fail on every system.
    [Fact(Timeout = 60_000)]
    public async Task ADeleteThatIsRefusedKeepsTheSessionAndTheKeyAsync()
    {
        Directory.CreateDirectory(AccountPath);
        File.WriteAllText(TokenStorageEncryption.KeyFilePath, "saved-key");
        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_isLoggingIn").SetValue(commands, true);

        CommandResponse refused = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "logout", Type = "logout" });

        Assert.False(refused.Success, $"Log out answered '{refused.Message}' although the delete was refused");
        Assert.True(File.Exists(TokenStorageEncryption.KeyFilePath), "the key of a login that stays was deleted");
        Assert.True((bool)DaemonReliabilityTests.PrivateField(commands, "_isLoggingIn").GetValue(commands)!,
            "a log out that failed ended the sign-in");
        DaemonReliabilityTests.PrivateField(commands, "_isLoggingIn").SetValue(commands, false);
    }

    [Fact]
    public void AFileFullOfZeroBytesHoldsNoLogin()
    {
        File.WriteAllBytes(AccountPath, new byte[64]);

        Assert.Null(SavedLoginOutlivesRefusedReadsTests.Load().CurrentUsername);
    }

    // An earlier sent login is saved here, so the same one is the container's own.
    [Fact(Timeout = 60_000)]
    public async Task ASentLoginThatIsAlreadySavedIsErasedWhenSteamRefusesItAsync()
    {
        string token = StoredLoginTests.Token(30);
        SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", token);
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"),
            sentLogin: new AutoLoginCredentials { Username = "saved-user", RefreshToken = token });

        Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.Revoked);

        Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure);
        Assert.True(string.IsNullOrEmpty(SavedLoginOutlivesRefusedReadsTests.Load().AccessToken),
            "the refused login stayed saved, so the next Log in uses it once more");
    }

    public enum Refused
    {
        FolderAtTheRead,
        KeyAtTheRead
    }

    // Signing in again cures a lost login, and only a readable Config folder or key cures this, so the manager is told
    // which one it is.
    [Theory(Timeout = 60_000)]
    [InlineData(Refused.FolderAtTheRead, "login-file-unreadable")]
    [InlineData(Refused.KeyAtTheRead, "login-file-unreadable")]
    public async Task AFailedSignInNamesALoginThatCannotBeReadAndNoFailedSaveAsync(Refused refused, string? reasonCode)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string keyPath = TokenStorageEncryption.KeyFilePath;
        SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", "saved-token");

        JsonElement push = await ReadSignInPushAsync(async commands =>
        {
            if (refused == Refused.FolderAtTheRead)
            {
                SavedLoginOutlivesRefusedReadsTests.RefuseFolder();
            }
            else
            {
                // A link to itself fails every open of the key file.
                File.Delete(keyPath);
                File.CreateSymbolicLink(keyPath, keyPath);
            }
            try
            {
                await SignInReasonInStatusTests.LogInAsync(commands);
                await SignInReasonInStatusTests.SignInEndsAsync(commands);
            }
            finally
            {
                if (refused == Refused.FolderAtTheRead)
                {
                    SavedLoginOutlivesRefusedReadsTests.OpenFolder();
                }
            }
        });

        Assert.Equal(("awaiting-login", "Steam sign-in did not complete. Sign in again.", "auth-lost", reasonCode),
            (Text(push, "state"), Text(push, "message"), Text(push, "errorCode"), Text(push, "reasonCode")));
    }

    // When Steam refuses a saved login and the file cannot be changed because storage.key cannot be read, the person
    // reads that Steam refused the login, and the log names the file.
    [Fact(Timeout = 60_000)]
    public async Task ARefusedSaveAtLogonPushesNoReadReasonAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string keyPath = TokenStorageEncryption.KeyFilePath;
        SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", "saved-token");
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"));

        Exception? refusal;
        string? previousLogFile = FileLogger.LogFilePath;
        string logFile = Path.Combine(Path.GetTempPath(), $"steam-refused-save-{Guid.NewGuid():N}.log");
        FileLogger.LogFilePath = logFile;
        File.Delete(keyPath);
        File.CreateSymbolicLink(keyPath, keyPath);
        try
        {
            refusal = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(
                session, disconnectAfterRefusal: false, EResult.Revoked);
        }
        finally
        {
            File.Delete(keyPath);
            FileLogger.LogFilePath = previousLogFile;
        }
        string log = File.ReadAllText(logFile);
        File.Delete(logFile);
        File.Delete(AccountPath);

        Assert.Contains(AccountPath, log, StringComparison.Ordinal);
        Assert.Equal(EResult.Revoked, Assert.IsType<SteamKit2.Authentication.AuthenticationException>(refusal).Result);
        JsonElement push = await ReadSignInPushAsync(async commands =>
        {
            await SignInReasonInStatusTests.LogInAsync(commands);
            await SignInReasonInStatusTests.FailTheQuestionAsync(
                (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!,
                refusal!);
            await SignInReasonInStatusTests.SignInEndsAsync(commands);
        });

        Assert.Equal(("awaiting-login", "Steam sign-in did not complete. Sign in again.", "login-failed", null),
            (Text(push, "state"), Text(push, "message"), Text(push, "errorCode"), Text(push, "reasonCode")));
        Assert.False(push.TryGetProperty("reasonCode", out _), $"the push names a reason: {push}");
    }

    [Fact]
    public void LegacyPlainLoginLoadsWhenEncryptionKeyCannotBeRead()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string token = StoredLoginTests.Token(30);
        UserAccountStore seed = SavedLoginOutlivesRefusedReadsTests.Load();
        seed.CurrentUsername = "saved-user";
        seed.AccessToken = token;
        byte[] plainBytes;
        using (var plain = new MemoryStream())
        {
            ProtoBuf.Serializer.Serialize(plain, seed);
            plainBytes = plain.ToArray();
        }
        File.WriteAllBytes(AccountPath, plainBytes);

        string keyPath = TokenStorageEncryption.KeyFilePath;
        File.Delete(keyPath);
        File.CreateSymbolicLink(keyPath, keyPath);
        try
        {
            UserAccountStore loaded = SavedLoginOutlivesRefusedReadsTests.Load();
            Assert.Equal("saved-user", loaded.CurrentUsername);
            Assert.Equal(token, loaded.AccessToken);
            Assert.True(loaded.AccessTokenIsValid());
            Assert.Equal(plainBytes, File.ReadAllBytes(AccountPath));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    /// <returns>The value the push holds under the name, or null when it holds nothing under it.</returns>
    internal static string? Text(JsonElement push, string name) => push.TryGetProperty(name, out JsonElement value) ? value.GetString() : null;

    /// <returns>What a connected client reads as the next sign-in state while <paramref name="act"/> runs.</returns>
    internal static async Task<JsonElement> ReadSignInPushAsync(Func<SocketCommandInterface, Task> act)
    {
        using var free = new TcpListener(IPAddress.Loopback, 0);
        free.Start();
        int port = ((IPEndPoint)free.LocalEndpoint).Port;
        free.Stop();
        using var commands = new SocketCommandInterface(port);
        await commands.StartAsync();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        NetworkStream stream = client.GetStream();
        // The answer shows that the daemon knows this client, so a push sent afterward reaches it.
        byte[] status = JsonSerializer.SerializeToUtf8Bytes(new CommandRequest { Id = "status", Type = "status" }, DaemonSerializationContext.Default.CommandRequest);
        await stream.WriteAsync(BitConverter.GetBytes(status.Length));
        await stream.WriteAsync(status);
        await ReadFrameAsync(stream);

        await act(commands);
        while (true)
        {
            JsonElement frame = await ReadFrameAsync(stream);
            if (Text(frame, "type") == "auth-state")
            {
                return frame.GetProperty("data");
            }
        }
    }

    private static async Task<JsonElement> ReadFrameAsync(NetworkStream stream)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        byte[] length = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(length, limit.Token);
        byte[] frame = new byte[BitConverter.ToInt32(length)];
        await stream.ReadExactlyAsync(frame, limit.Token);
        using JsonDocument document = JsonDocument.Parse(frame);
        return document.RootElement.Clone();
    }
}
