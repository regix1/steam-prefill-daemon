using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A saved login asks nobody, so its log-on can be sent before the helper has begun to look for one.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SteamOnThisMachineTests : IDisposable
{
    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    [Fact(Timeout = 60_000)]
    public async Task ALogonThatWasSentBeforeTheHelperLooksIsAnsweredOnceAsync()
    {
        string token = StoredLoginTests.Token(30);
        await using var steam = new SteamOnThisMachine();
        using var commands = new SocketCommandInterface(0);
        Task<Steam3Session> connected = StoredLoginTests.ConnectWithoutSteam(commands);
        Task<CommandResponse> signIn = ConcurrentPrefillTests.InvokeAsync(commands,
            await SignInWhileARunDrainsTests.SignInRequestAsync(commands, "provide-auto-login", "saved-user", token));
        Steam3Session session = await connected.WaitAsync(ConnectedDaemon.Limit);
        await ConcurrentPrefillTests.WaitUntilAsync(
            () => (bool)DaemonReliabilityTests.PrivateField(session, "_logonRequested").GetValue(session)!);

        steam.Answer(session);

        CommandResponse signedIn = await signIn.WaitAsync(ConnectedDaemon.Limit);
        Assert.True(signedIn.Success, signedIn.Error);
        Assert.Equal([token], steam.Logons);
    }
}
