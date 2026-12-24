using System.IdentityModel.Tokens.Jwt;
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
        string token = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(expires: DateTime.UtcNow.AddDays(30)));
        SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", token);
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"),
            sentLogin: new AutoLoginCredentials { Username = "saved-user", RefreshToken = token });

        Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, EResult.Revoked);

        Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure);
        Assert.True(string.IsNullOrEmpty(SavedLoginOutlivesRefusedReadsTests.Load().AccessToken),
            "the refused login stayed saved, so the next Log in uses it once more");
    }
}
