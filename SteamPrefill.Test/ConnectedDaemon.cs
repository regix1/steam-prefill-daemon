using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SteamPrefill.Api;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A started daemon with one connected client, which sends its commands over the socket as the manager does. So they go
/// through the command lanes, and a wait in one command holds back every command that waits behind it.
/// </summary>
internal sealed class ConnectedDaemon : IAsyncDisposable
{
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    private readonly string? _originalSecret;
    private readonly TcpClient _client = new();
    private readonly TcpClient _otherClient = new();
    private readonly SemaphoreSlim _writing = new(1, 1);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<JsonElement>> _answers = new();
    private readonly ConcurrentQueue<JsonElement> _events = new();

    private ConnectedDaemon(string? originalSecret, TimeProvider clock)
    {
        Commands = new SocketCommandInterface(0, clock);
        _originalSecret = originalSecret;
    }

    public SocketCommandInterface Commands { get; }

    /// <summary>The data of every sign-in message that arrived, in their order.</summary>
    public JsonElement[] AuthStates => EventsOf("auth-state");

    /// <summary>The data of every question that arrived, in their order.</summary>
    public JsonElement[] Questions => EventsOf("credential-challenge");

    public static async Task<ConnectedDaemon> StartAsync(TimeProvider? clock = null)
    {
        // The daemon reads it when it is created, and a client would have to send it first.
        string? originalSecret = Environment.GetEnvironmentVariable("PREFILL_SOCKET_SECRET");
        Environment.SetEnvironmentVariable("PREFILL_SOCKET_SECRET", null);
        var daemon = new ConnectedDaemon(originalSecret, clock ?? TimeProvider.System);
        await daemon.Commands.StartAsync();
        await daemon.ConnectAsync(daemon._client);
        _ = daemon.ReadAsync();
        return daemon;
    }

    public Task<JsonElement> SendAsync(string type) => SendAsync(new CommandRequest { Type = type });

    /// <summary>Sends a command under an id of its own and returns its answer.</summary>
    public async Task<JsonElement> SendAsync(CommandRequest request)
    {
        request.Id = Guid.NewGuid().ToString("D");
        TaskCompletionSource<JsonElement> answer = _answers.GetOrAdd(request.Id, _ => NewAnswer());
        await _writing.WaitAsync();
        try
        {
            await DaemonReliabilityTests.WriteRequestAsync(_client.GetStream(), request);
        }
        finally
        {
            _writing.Release();
        }
        return await answer.Task;
    }

    /// <summary>Sends the command that signs in, with this saved login when it needs one.</summary>
    public async Task<JsonElement> SignInAsync(string command, string username, string refreshToken)
        => await SendAsync(await SignInWhileARunDrainsTests.SignInRequestAsync(Commands, command, username, refreshToken));

    /// <summary>Logs in with user name and password, and returns the question after those two.</summary>
    public async Task<JsonElement> LogInAsync(string username)
    {
        int asked = Questions.Length;
        AssertSuccess(await SendAsync("login").WaitAsync(Limit));
        foreach (string answer in new[] { username, "password" })
        {
            AssertSuccess(await AnswerAsync(await WaitForQuestionAsync(asked++), answer));
        }
        return await WaitForQuestionAsync(asked);
    }

    /// <summary>Waits for the question after the first <paramref name="asked"/> ones.</summary>
    public async Task<JsonElement> WaitForQuestionAsync(int asked)
    {
        await ConcurrentPrefillTests.WaitUntilAsync(() => Questions.Length > asked);
        return Questions[asked];
    }

    /// <summary>Answers a question and returns what the daemon says to the answer.</summary>
    public async Task<JsonElement> AnswerAsync(JsonElement question, string value)
    {
        EncryptedCredentialResponse answer = PhoneApprovalCodeTests.EncryptForCurrentChallenge(
            question.GetProperty("challengeId").GetString()!, value);
        return await SendAsync(new CommandRequest
        {
            Type = "provide-credential",
            Parameters = new()
            {
                ["challengeId"] = answer.ChallengeId,
                ["clientPublicKey"] = answer.ClientPublicKey,
                ["encryptedCredential"] = answer.EncryptedCredential,
                ["nonce"] = answer.Nonce,
                ["tag"] = answer.Tag
            }
        }).WaitAsync(Limit);
    }

    public async Task<JsonElement> StatusAsync() => (await SendAsync("status").WaitAsync(Limit)).GetProperty("data");

    /// <summary>Asks for the status until it fits, and returns that answer.</summary>
    public async Task<JsonElement> WaitForStatusAsync(Func<JsonElement, bool> fits, TimeSpan? limit = null)
    {
        DateTime end = DateTime.UtcNow + (limit ?? Limit);
        while (true)
        {
            JsonElement status = await StatusAsync();
            if (fits(status))
            {
                return status;
            }
            Assert.True(DateTime.UtcNow < end, $"the status stayed {status.GetRawText()}");
            await Task.Delay(10);
        }
    }

    /// <summary>Waits for the first sign-in message that fits.</summary>
    public async Task<JsonElement> WaitForStateAsync(Func<JsonElement, bool> fits)
    {
        await ConcurrentPrefillTests.WaitUntilAsync(() => AuthStates.Any(fits));
        return AuthStates.First(fits);
    }

    /// <summary>
    /// Connects a second client and holds what is sent to it, so a message to every client is still going out until the
    /// lock is released. That has to be within 4 seconds, or the daemon closes the client.
    /// </summary>
    public async Task<SemaphoreSlim> HoldMessagesAsync()
    {
        IDictionary clients = ServerClients();
        object[] before = clients.Values.Cast<object>().ToArray();
        await ConnectAsync(_otherClient);
        object other = clients.Values.Cast<object>().Except(before).Single();
        var sendLock = (SemaphoreSlim)other.GetType().GetProperty("SendLock")!.GetValue(other)!;
        await sendLock.WaitAsync();
        return sendLock;
    }

    public static bool Flag(JsonElement answer, string name) => answer.TryGetProperty(name, out JsonElement value) && value.GetBoolean();

    public static void AssertSuccess(JsonElement answer) => Assert.True(Flag(answer, "success"), answer.GetRawText());

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Commands.StopAsync();
            Commands.Dispose();
        }
        finally
        {
            _client.Dispose();
            _otherClient.Dispose();
            Environment.SetEnvironmentVariable("PREFILL_SOCKET_SECRET", _originalSecret);
        }
    }

    private static TaskCompletionSource<JsonElement> NewAnswer() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private JsonElement[] EventsOf(string type) => _events
        .Where(message => SavedLoginFileTests.Text(message, "type") == type)
        .Select(message => message.GetProperty("data")).ToArray();

    private object Server() => DaemonReliabilityTests.PrivateField(Commands, "_socketServer").GetValue(Commands)!;

    private IDictionary ServerClients()
    {
        object server = Server();
        return (IDictionary)DaemonReliabilityTests.PrivateField(server, "_clients").GetValue(server)!;
    }

    private async Task ConnectAsync(TcpClient client)
    {
        object server = Server();
        var listener = (Socket)DaemonReliabilityTests.PrivateField(server, "_listener").GetValue(server)!;
        IDictionary clients = ServerClients();
        int before = clients.Count;
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndPoint!).Port);
        await ConcurrentPrefillTests.WaitUntilAsync(() => clients.Count == before + 1);
    }

    private async Task ReadAsync()
    {
        try
        {
            while (true)
            {
                using JsonDocument frame = JsonDocument.Parse(await DaemonReliabilityTests.ReadFrameBytesAsync(_client.GetStream()));
                JsonElement message = frame.RootElement.Clone();
                // Only events carry a type.
                if (message.TryGetProperty("type", out _))
                {
                    _events.Enqueue(message);
                }
                else
                {
                    _answers.GetOrAdd(message.GetProperty("id").GetString()!, _ => NewAnswer()).TrySetResult(message);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The connection has ended.
        }
    }
}
