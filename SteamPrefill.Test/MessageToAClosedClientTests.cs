using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SteamPrefill.Api;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A client goes away while the daemon has a message for every client. The daemon notes it once, the other clients get the
/// message, and the sign-in that sent it goes on.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class MessageToAClosedClientTests : IDisposable
{
    private const string Person = "new-user";

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private readonly ConcurrentQueue<string> _log = new();

    public void Dispose() => _emptyConfig.Dispose();

    // Every kind of message the daemon sends to all its clients.
    [Theory(Timeout = 60_000)]
    [InlineData("question")]
    [InlineData("sign-in state")]
    [InlineData("progress")]
    public async Task AMessageToAClosedClientIsNotedOnceAsync(string kind)
    {
        await using ConnectedDaemon daemon = await StartAsync();
        SocketServer server = Server(daemon);
        string closed = await AddAClosedClientAsync(server);

        Exception? failure = await Record.ExceptionAsync(() => kind switch
        {
            "question" => server.BroadcastCredentialChallengeAsync(
                new CredentialChallengeEvent(SecureCredentialExchange.CreateChallenge("username"))),
            "sign-in state" => server.BroadcastAuthStateAsync(new AuthStateEvent("awaiting-login", "Login required")),
            _ => server.BroadcastProgressAsync(new ProgressEvent(new PrefillProgressUpdate()))
        });

        Assert.True(failure is null, $"the daemon got {failure?.GetType().Name} for a client that is gone: {failure?.Message}");
        Assert.Single(_log, line => line.Contains($"Failed to send event to {closed}", StringComparison.Ordinal));
        if (kind == "question") { await daemon.WaitForQuestionAsync(0); }
        if (kind == "sign-in state") { await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "state") == "awaiting-login"); }
    }

    [Theory(Timeout = 60_000)]
    [InlineData("login")]
    [InlineData("provide-auto-login")]
    public async Task ASignInGoesOnWhenAClientIsGoneAsync(string command)
    {
        await using var steam = new SteamOnThisMachine();
        await using ConnectedDaemon daemon = await StartAsync();
        await AddAClosedClientAsync(Server(daemon));

        _ = command == "login" ? steam.AnswerNextSignIn(daemon.Commands) : SignInKeptInMemoryTests.AnswerSavedLoginAsync(daemon.Commands, steam);
        // The released daemon ends the sign-in at its first question and takes no answer any more. The status below tells.
        if (command == "login")
        {
            _ = await Record.ExceptionAsync(async () => await daemon.AnswerAsync(await daemon.LogInAsync(Person), "ABCDE"));
        }
        else
        {
            await daemon.SignInAsync(command, Person, StoredLoginTests.Token(30)).WaitAsync(ConnectedDaemon.Limit);
        }
        JsonElement status = await daemon.WaitForStatusAsync(answer => !ConnectedDaemon.Flag(answer, "isLoggingIn"));

        Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"),
            $"the sign-in ended because a client was gone: {string.Join(", ", daemon.AuthStates.Select(state => state.GetRawText()))}");
        await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "state") == "logged-in");
    }

    private async Task<ConnectedDaemon> StartAsync()
    {
        ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        SocketServer server = Server(daemon);
        DaemonReliabilityTests.PrivateField(server, "_progress").SetValue(server, new SocketCommandInterface.SocketProgress(logWriter: _log.Enqueue));
        return daemon;
    }

    private static SocketServer Server(ConnectedDaemon daemon)
        => (SocketServer)DaemonReliabilityTests.PrivateField(daemon.Commands, "_socketServer").GetValue(daemon.Commands)!;

    // The server drops a client soon after it is gone. Putting it back makes the next message meet it every time.
    private async Task<string> AddAClosedClientAsync(SocketServer server)
    {
        var clients = (IDictionary)DaemonReliabilityTests.PrivateField(server, "_clients").GetValue(server)!;
        var listener = (Socket)DaemonReliabilityTests.PrivateField(server, "_listener").GetValue(server)!;
        object[] others = clients.Keys.Cast<object>().ToArray();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndPoint!).Port);
        await ConcurrentPrefillTests.WaitUntilAsync(() => clients.Count == others.Length + 1);
        string id = (string)clients.Keys.Cast<object>().Except(others).Single();
        object entry = clients[id]!;
        client.Close();
        await ConcurrentPrefillTests.WaitUntilAsync(() => _log.Any(line => line.Contains($"Client disconnected: {id}", StringComparison.Ordinal)));
        clients[id] = entry;
        return id;
    }
}
