using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class LogoutDuringStatusReadTests : IDisposable
{
    private const uint AppId = 222;
    private readonly string _accountPath = AppConfig.AccountSettingsStorePath;
    private readonly string _keyPath = TokenStorageEncryption.KeyFilePath;
    private readonly bool _accountExisted;
    private readonly string? _originalAccount;
    private readonly bool _keyExisted;
    private readonly string? _originalKey;

    public LogoutDuringStatusReadTests()
    {
        _accountExisted = File.Exists(_accountPath);
        _originalAccount = _accountExisted ? File.ReadAllText(_accountPath) : null;
        _keyExisted = File.Exists(_keyPath);
        _originalKey = _keyExisted ? File.ReadAllText(_keyPath) : null;
    }

    public void Dispose()
    {
        LogoutClearsStorageKeyTests.RestoreOrDelete(_accountPath, _accountExisted, _originalAccount);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_keyPath, _keyExisted, _originalKey);
    }

    [Fact(Timeout = 30_000)]
    public async Task LogoutDuringStatusReads_RepliesAuthLostInsteadOfDisposedError()
    {
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        var console = new TestConsole();
        var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
        catalog.AddGame(AppId);
        AppInfoHandler appHandler = catalog.CreateHandler(console);

        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        var manager = new SteamManager(console, new DownloadArguments(), session, appInfoHandler: appHandler);
        DaemonReliabilityTests.PrivateField(api, "_steamManager").SetValue(api, manager);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        DaemonReliabilityTests.PrivateField(api, "_selectedAppsCache").SetValue(api, new List<uint> { AppId });

        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);

        Assert.Equal(DaemonCommandLane.Concurrent, SocketCommandInterface.ClassifyCommand("get-selected-apps-status"));
        Assert.Equal(DaemonCommandLane.Serialized, SocketCommandInterface.ClassifyCommand("logout"));

        // Hold AppDetailsLock so the first read stays inside _preparation until logout finishes disposing SteamManager.
        await appHandler.AppDetailsLock.WaitAsync();
        bool holdsDetailsLock = true;
        try
        {
            Task<CommandResponse> firstRead = ConcurrentPrefillTests.InvokeAsync(
                commands,
                new CommandRequest { Id = "status-1", Type = "get-selected-apps-status" });
            Assert.False(firstRead.IsCompleted);

            Task<CommandResponse> waitingRead = ConcurrentPrefillTests.InvokeAsync(
                commands,
                new CommandRequest { Id = "status-2", Type = "get-selected-apps-status" });
            Assert.False(waitingRead.IsCompleted);

            CommandResponse logout = await ConcurrentPrefillTests.InvokeAsync(
                commands,
                new CommandRequest { Id = "logout-1", Type = "logout" }).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(logout.Success, logout.Error);

            appHandler.AppDetailsLock.Release();
            holdsDetailsLock = false;
            CommandResponse firstReply = await firstRead.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(
                !firstReply.Success && firstReply.ErrorCode == "auth-lost" && firstReply.RequiresLogin,
                $"In-flight status read after logout returned success={firstReply.Success}, errorCode={firstReply.ErrorCode ?? "<null>"}, requiresLogin={firstReply.RequiresLogin}, error={firstReply.Error}");

            CommandResponse waitingReply = await waitingRead.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(
                !waitingReply.Success && waitingReply.ErrorCode == "auth-lost" && waitingReply.RequiresLogin,
                $"Queued status read after logout returned success={waitingReply.Success}, errorCode={waitingReply.ErrorCode ?? "<null>"}, requiresLogin={waitingReply.RequiresLogin}, error={waitingReply.Error}");
        }
        finally
        {
            if (holdsDetailsLock)
            {
                appHandler.AppDetailsLock.Release();
            }
        }
    }
}
