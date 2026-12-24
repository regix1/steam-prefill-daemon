using System.IdentityModel.Tokens.Jwt;
using System.Runtime.CompilerServices;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class RefusedLogonKeepsCellIdTests : IDisposable
{
    private const string SavedCellId = "4211";
    private const uint OkCellId = 4212;
    private readonly string _accountPath = AppConfig.AccountSettingsStorePath;
    private readonly string _keyPath = TokenStorageEncryption.KeyFilePath;
    private readonly string _cellIdPath = AppConfig.CachedCellIdPath;
    private readonly bool _accountExisted;
    private readonly string? _originalAccount;
    private readonly bool _keyExisted;
    private readonly string? _originalKey;
    private readonly bool _cellIdExisted;
    private readonly string? _originalCellId;

    public RefusedLogonKeepsCellIdTests()
    {
        _accountExisted = File.Exists(_accountPath);
        _originalAccount = _accountExisted ? File.ReadAllText(_accountPath) : null;
        _keyExisted = File.Exists(_keyPath);
        _originalKey = _keyExisted ? File.ReadAllText(_keyPath) : null;
        _cellIdExisted = File.Exists(_cellIdPath);
        _originalCellId = _cellIdExisted ? File.ReadAllText(_cellIdPath) : null;
    }

    public void Dispose()
    {
        LogoutClearsStorageKeyTests.RestoreOrDelete(_accountPath, _accountExisted, _originalAccount);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_keyPath, _keyExisted, _originalKey);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_cellIdPath, _cellIdExisted, _originalCellId);
    }

    [Fact(Timeout = 30_000)]
    public async Task RefusedAndDroppedLogons_KeepSavedCellId_WhileSuccessfulLogonUpdatesIt()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_cellIdPath)!);
        var failures = new List<string>();

        foreach (EResult result in new[] { EResult.InvalidPassword, EResult.NoConnection })
        {
            await File.WriteAllTextAsync(_cellIdPath, SavedCellId);
            using var session = new Steam3Session(new TestConsole());
            var store = (UserAccountStore)DaemonReliabilityTests.PrivateField(session, "_userAccountStore").GetValue(session)!;
            store.CurrentUsername = "saved-user";
            store.AccessToken = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(expires: DateTime.UtcNow.AddDays(30)));
            store.Save();

            _ = await DaemonReliabilityTests.RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, result);
            string after = File.ReadAllText(_cellIdPath);
            if (!string.Equals(after, SavedCellId, StringComparison.Ordinal))
            {
                failures.Add($"EResult.{result} overwrote saved CellID '{SavedCellId}' with '{after}'.");
            }
        }

        await File.WriteAllTextAsync(_cellIdPath, SavedCellId);
        using (var okSession = new Steam3Session(new TestConsole()))
        {
            var client = (SteamClient)DaemonReliabilityTests.PrivateField(okSession, "_steamClient").GetValue(okSession)!;
            var loggedOnTask = (TaskCompletionSource<SteamUser.LoggedOnCallback>)DaemonReliabilityTests.PrivateField(okSession, "_loggedOn").GetValue(okSession)!;
            var okCallback = (SteamUser.LoggedOnCallback)RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOnCallback));
            typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.Result))!.SetValue(okCallback, EResult.OK);
            typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.CellID))!.SetValue(okCallback, OkCellId);
            AppSteamLeavesOutTests.PostCallback(client, new JobID(0), okCallback);
            await loggedOnTask.Task.WaitAsync(TimeSpan.FromSeconds(5));

            string afterOk = File.ReadAllText(_cellIdPath);
            if (!string.Equals(afterOk, OkCellId.ToString(), StringComparison.Ordinal))
            {
                failures.Add($"EResult.OK did not update CellID to '{OkCellId}', got '{afterOk}'.");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }
}
