using System.IdentityModel.Tokens.Jwt;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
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
        store.AccessToken = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(expires: DateTime.UtcNow.AddDays(30)));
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
}
