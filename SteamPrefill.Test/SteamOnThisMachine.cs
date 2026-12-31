using System.Collections;
using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;

namespace SteamPrefill.Test;

/// <summary>
/// Answers the requests of a session the way Steam does, from the password to the license list, and opens no connection.
/// Its properties are set before a session is handed over, unless they say otherwise.
/// </summary>
internal sealed class SteamOnThisMachine : IAsyncDisposable
{
    private static readonly RSAParameters PasswordKey = CreatePasswordKey();

    private readonly CancellationTokenSource _stopped = new();
    private readonly ConcurrentBag<Task> _answering = new();
    private volatile bool _approved;
    private int _codesSent;

    /// <summary>The login Steam hands out once a code or the phone approval was accepted.</summary>
    public string RefreshToken { get; init; } = StoredLoginTests.Token(30);

    public EAuthSessionGuardType Guard { get; init; } = EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceCode;

    /// <summary>What Steam says to a code, and when. Gets the number of the code, 1 for the first.</summary>
    public Func<int, Task<EResult>> CheckCodeAsync { get; init; } = _ => Task.FromResult(EResult.OK);

    /// <summary>What Steam says to a log-on, and when.</summary>
    public Func<Task<EResult>> CheckLogonAsync { get; init; } = () => Task.FromResult(EResult.OK);

    /// <summary>How many codes Steam was sent.</summary>
    public int CodesSent => Volatile.Read(ref _codesSent);

    /// <summary>The logins Steam was sent with a log-on.</summary>
    public ConcurrentQueue<string> Logons { get; } = new();

    /// <summary>The person confirms the sign-in on the phone, at any time.</summary>
    public void Approve() => _approved = true;

    /// <summary>Answers the next sign-in of the daemon.</summary>
    public Task<Steam3Session> AnswerNextSignIn(SocketCommandInterface commands)
    {
        Task<Steam3Session> connected = StoredLoginTests.ConnectWithoutSteam(commands);
        return connected.ContinueWith(session =>
        {
            Answer(session.Result);
            return session.Result;
        }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    public void Answer(Steam3Session session)
    {
        CancellationToken cancellationToken = _stopped.Token;
        _answering.Add(Task.Run(() => AnswerAsync(session, cancellationToken), CancellationToken.None));
    }

    public async ValueTask DisposeAsync()
    {
        await _stopped.CancelAsync();
        await Task.WhenAll(_answering);
        _stopped.Dispose();
    }

    private async Task AnswerAsync(Steam3Session session, CancellationToken cancellationToken)
    {
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        object jobManager = typeof(SteamClient).GetField("jobManager", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        var jobs = (IDictionary)jobManager.GetType().GetField("asyncJobs", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(jobManager)!;
        FieldInfo loggedOn = DaemonReliabilityTests.PrivateField(session, "_loggedOn");
        object answeredLogon = loggedOn.GetValue(session)!;
        var answered = new HashSet<JobID>();
        while (!cancellationToken.IsCancellationRequested)
        {
            foreach (AsyncJob job in jobs.Values.Cast<AsyncJob>().ToArray())
            {
                if (answered.Add(job.JobID))
                {
                    _ = AnswerJobAsync(client, job);
                }
            }

            object logon = loggedOn.GetValue(session)!;
            if (!ReferenceEquals(logon, answeredLogon) && (bool)DaemonReliabilityTests.PrivateField(session, "_logonRequested").GetValue(session)!)
            {
                answeredLogon = logon;
                _ = AnswerLogonAsync(session, client);
            }
            await Task.Delay(5, CancellationToken.None);
        }
    }

    private async Task AnswerLogonAsync(Steam3Session session, SteamClient client)
    {
        var details = (SteamUser.LogOnDetails)DaemonReliabilityTests.PrivateField(session, "_logonDetails").GetValue(session)!;
        Logons.Enqueue(details.AccessToken!);
        EResult result = await CheckLogonAsync();
        AtomicCredentialAndCellIdWriteTests.PostLoggedOnCellId(client, 1, result);
        if (result == EResult.OK)
        {
            var licenses = (TaskCompletionSource<bool>)DaemonReliabilityTests.PrivateField(session, "_licenses").GetValue(session)!;
            licenses.TrySetResult(true);
        }
    }

    private async Task AnswerJobAsync(SteamClient client, AsyncJob job)
    {
        switch (job)
        {
            case AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CAuthentication_GetPasswordRSAPublicKey_Response>>:
                Post(client, job, EResult.OK, new CAuthentication_GetPasswordRSAPublicKey_Response
                {
                    publickey_mod = System.Convert.ToHexString(PasswordKey.Modulus!),
                    publickey_exp = System.Convert.ToHexString(PasswordKey.Exponent!),
                    timestamp = 1
                });
                break;
            case AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CAuthentication_BeginAuthSessionViaCredentials_Response>>:
                var begun = new CAuthentication_BeginAuthSessionViaCredentials_Response { client_id = 1, request_id = [1], interval = 0.05f, steamid = 1 };
                begun.allowed_confirmations.Add(new CAuthentication_AllowedConfirmation { confirmation_type = Guard });
                Post(client, job, EResult.OK, begun);
                break;
            case AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CAuthentication_UpdateAuthSessionWithSteamGuardCode_Response>>:
                EResult result = await CheckCodeAsync(Interlocked.Increment(ref _codesSent));
                if (result == EResult.OK)
                {
                    _approved = true;
                }
                Post(client, job, result, new CAuthentication_UpdateAuthSessionWithSteamGuardCode_Response());
                break;
            case AsyncJob<SteamUnifiedMessages.ServiceMethodResponse<CAuthentication_PollAuthSessionStatus_Response>>:
                Post(client, job, EResult.OK, new CAuthentication_PollAuthSessionStatus_Response { refresh_token = _approved ? RefreshToken : "", access_token = "" });
                break;
        }
    }

    // SteamKit builds these answers only from a packet, so their values are set directly.
    private static void Post<T>(SteamClient client, AsyncJob job, EResult result, T body) where T : ProtoBuf.IExtensible, new()
    {
        var answer = (SteamUnifiedMessages.ServiceMethodResponse<T>)RuntimeHelpers.GetUninitializedObject(typeof(SteamUnifiedMessages.ServiceMethodResponse<T>));
        SetValue(answer, nameof(answer.Result), result);
        SetValue(answer, nameof(answer.Body), body);
        AppSteamLeavesOutTests.PostCallback(client, job.JobID, answer);
    }

    private static void SetValue<T>(object answer, string property, T value)
        => answer.GetType().GetField($"<{property}>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(answer, value);

    private static RSAParameters CreatePasswordKey()
    {
        using RSA key = RSA.Create(2048);
        return key.ExportParameters(includePrivateParameters: false);
    }
}
