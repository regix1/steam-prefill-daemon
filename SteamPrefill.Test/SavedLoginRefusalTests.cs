using System.Reflection;
using System.Text.Json;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models.Exceptions;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class SavedLoginRefusalTests : IDisposable
{
    private readonly string _accountPath = AppConfig.AccountSettingsStorePath;
    private readonly string _keyPath = TokenStorageEncryption.KeyFilePath;
    private readonly bool _accountFileExisted;
    private readonly string? _originalAccountContent;
    private readonly bool _keyFileExisted;
    private readonly string? _originalKeyContent;

    public SavedLoginRefusalTests()
    {
        _accountFileExisted = File.Exists(_accountPath);
        _originalAccountContent = _accountFileExisted ? File.ReadAllText(_accountPath) : null;
        _keyFileExisted = File.Exists(_keyPath);
        _originalKeyContent = _keyFileExisted ? File.ReadAllText(_keyPath) : null;
    }

    public void Dispose()
    {
        LogoutClearsStorageKeyTests.RestoreOrDelete(_accountPath, _accountFileExisted, _originalAccountContent);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_keyPath, _keyFileExisted, _originalKeyContent);
    }

    [Theory(Timeout = 60_000)]
    [InlineData(EResult.AccessDenied, false)]
    [InlineData(EResult.AccessDenied, true)]
    [InlineData(EResult.InvalidPassword, false)]
    [InlineData(EResult.InvalidPassword, true)]
    [InlineData(EResult.Expired, false)]
    public async Task RefusedSavedLogin_ThrowsRefusalPushesLoginFailedAndClearsSavedToken(EResult result, bool disconnectAfterRefusal)
    {
        using var commands = new SocketCommandInterface(0);
        SocketAuthProvider auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
        using var session = new Steam3Session(new TestConsole(), auth);

        var store = (UserAccountStore)DaemonReliabilityTests.PrivateField(session, "_userAccountStore").GetValue(session)!;
        store.CurrentUsername = "saved-user";
        store.AccessToken = StoredLoginTests.Token(30);
        store.Save();

        EResult[] results = result == EResult.InvalidPassword && !disconnectAfterRefusal
            ? new[] { result, result, result }
            : new[] { result };
        Exception? failure = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal, results);
        string? pushCode = failure == null ? null : DaemonReliabilityTests.InvokeFailedSignInPushCode(commands, failure);
        UserAccountStore reloaded = UserAccountStore.LoadFromFile();

        Assert.True(
            failure is SteamKit2.Authentication.AuthenticationException refused && refused.Result == result,
            $"result={result}, disconnect={disconnectAfterRefusal}: expected AuthenticationException({result}), got {failure?.GetType().Name}: {failure?.Message}, pushCode={pushCode}, tokenStillSaved={!string.IsNullOrEmpty(reloaded.AccessToken)}");
        Assert.Equal("login-failed", pushCode);
        Assert.True(
            string.IsNullOrEmpty(reloaded.AccessToken),
            $"result={result}, disconnect={disconnectAfterRefusal}: refused saved token remained stored on disk");
    }

    // The manager explains a sign-in by its reason when there is one, so a refusal and a dropped connection name none.
    [Theory(Timeout = 60_000)]
    [InlineData(true, "login-failed")]
    [InlineData(false, "auth-lost")]
    public async Task RefusedOrLostLogin_IsPushedWithoutAReason(bool refused, string errorCode)
    {
        JsonElement push = await SavedLoginFileTests.ReadSignInPushAsync(async commands =>
        {
            if (refused)
            {
                // The daemon refuses a sent login that has run out the way Steam does, before it connects.
                string expired = StoredLoginTests.Token(-1);
                CommandRequest signIn = await SignInWhileARunDrainsTests.SignInRequestAsync(commands, "provide-auto-login", refreshToken: expired);
                await ConcurrentPrefillTests.InvokeAsync(commands, signIn).WaitAsync(TimeSpan.FromSeconds(20));
                return;
            }
            using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
            DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
            object generation = DaemonReliabilityTests.PrivateField(commands, "_loginGeneration").GetValue(commands)!;
            typeof(SocketCommandInterface).GetMethod("HandleAuthenticationLost", BindingFlags.Instance | BindingFlags.NonPublic)!
                .Invoke(commands, new object?[] { api, generation, null });
        });

        Assert.Equal(errorCode, SavedLoginFileTests.Text(push, "errorCode"));
        Assert.False(push.TryGetProperty("reasonCode", out _), $"the push names a reason: {push}");
    }

    [Fact(Timeout = 60_000)]
    public void DamagedKeyFileThatOpensForReadingOnly_ThrowsLoginFileUnreadableAndKeepsAccountFile()
    {
        UserAccountStore store = UserAccountStore.LoadFromFile(save => save());
        store.SetCredentialsFromToken("saved-user", "saved-token");
        byte[] savedAccount = File.ReadAllBytes(_accountPath);
        File.WriteAllText(_keyPath, "broken");

        LoginFileUnreadableException failure;
        using (new FileStream(_keyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            failure = Assert.Throws<LoginFileUnreadableException>(
                () => UserAccountStore.LoadFromFile(save => save()));
        }

        Assert.IsType<InvalidOperationException>(failure.InnerException);
        Assert.True(savedAccount.AsSpan().SequenceEqual(File.ReadAllBytes(_accountPath)),
            "the saved account file changed when the damaged key file could not be replaced");
    }
}
