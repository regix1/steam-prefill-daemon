using System.Reflection;
using System.Text.Json;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class SignInWhileARunDrainsTests : IDisposable
{
    public enum SteamAnswer
    {
        BeforeTheSignInIsLost,
        BetweenTheLossAndTheNewSignIn,
        AfterTheNewSignIn
    }

    private readonly string _accountPath = AppConfig.AccountSettingsStorePath;
    private readonly string _keyPath = TokenStorageEncryption.KeyFilePath;
    private readonly bool _accountFileExisted;
    private readonly string? _originalAccountContent;
    private readonly bool _keyFileExisted;
    private readonly string? _originalKeyContent;

    public SignInWhileARunDrainsTests()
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

    // A canceled run ends only when the manifest download it already sent is answered, so a new sign-in can arrive
    // while the run still drains. Both commands that start a sign-in then have to say that a prefill is active.
    [Theory(Timeout = 60_000)]
    [InlineData("login", SteamAnswer.BeforeTheSignInIsLost)]
    [InlineData("login", SteamAnswer.BetweenTheLossAndTheNewSignIn)]
    [InlineData("login", SteamAnswer.AfterTheNewSignIn)]
    [InlineData("provide-auto-login", SteamAnswer.BeforeTheSignInIsLost)]
    [InlineData("provide-auto-login", SteamAnswer.BetweenTheLossAndTheNewSignIn)]
    [InlineData("provide-auto-login", SteamAnswer.AfterTheNewSignIn)]
    public async Task SignInAfterALostSession_NamesTheActivePrefillWhileItDrains(string command, SteamAnswer answer)
    {
        var codeAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var codeAnswer = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        Steam3Session? session = null;
        using var harness = new ManagerHarness(manifestCode: _ => session!.SendTimedAsync(() =>
        {
            codeAsked.TrySetResult();
            return codeAnswer.Task;
        }, TimeSpan.FromSeconds(15), session.AuthLostToken));
        session = harness.Session;
        // The harness signs in without StartLogin, so the daemon is told about the loss the way StartLogin arranges it.
        session.AuthenticationLost += result => typeof(SocketCommandInterface)
            .GetMethod("HandleAuthenticationLost", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(harness.Commands, new object?[]
            {
                PrivateField(harness.Commands, "_api").GetValue(harness.Commands),
                PrivateField(harness.Commands, "_loginGeneration").GetValue(harness.Commands),
                result
            });
        // A sign-in that starts waits for the one before it, and this one was canceled, so none reaches Steam.
        var canceledSignIn = Task.FromCanceled(new CancellationToken(canceled: true));
        FieldInfo loginTask = PrivateField(harness.Commands, "_loginTask");
        loginTask.SetValue(harness.Commands, canceledSignIn);
        try
        {
            harness.AddGame(4100);
            StatusData status = await harness.StatusAsync();
            Assert.True((await InvokeAsync(harness.Commands, harness.PrefillRequest(status, 4100))).Success);
            await codeAsked.Task.WaitAsync(TimeSpan.FromSeconds(10));

            if (answer != SteamAnswer.BetweenTheLossAndTheNewSignIn)
            {
                codeAnswer.TrySetResult(1);
                await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            typeof(Steam3Session).GetMethod("InvalidateAuthentication", BindingFlags.Instance | BindingFlags.NonPublic)!
                .Invoke(session, new object?[] { null });
            if (answer == SteamAnswer.BeforeTheSignInIsLost)
                harness.ManifestReply.TrySetResult(OneChunkManifest());
            if (answer == SteamAnswer.BetweenTheLossAndTheNewSignIn)
                codeAnswer.TrySetResult(1);
            if (answer != SteamAnswer.AfterTheNewSignIn)
                await WaitUntilAsync(() => !harness.Owner.IsRunning);

            CommandRequest signIn = await SignInRequestAsync(harness.Commands, command);
            CommandResponse reply = await InvokeAsync(harness.Commands, signIn).WaitAsync(TimeSpan.FromSeconds(10));

            string? expectedCode = answer == SteamAnswer.AfterTheNewSignIn ? "prefill-active" : null;
            Assert.True(
                reply.ErrorCode == expectedCode && reply.Error != "The prefill daemon could not complete the request. Try again.",
                $"{command} with Steam's answer {answer} replied success={reply.Success}, code '{reply.ErrorCode}', error '{reply.Error}'; expected code '{expectedCode}' and never the general text.");
        }
        finally
        {
            codeAnswer.TrySetResult(1);
            harness.ManifestReply.TrySetResult(OneChunkManifest());
            // Disposing the daemon waits for its sign-in task and would throw for the canceled one.
            if (ReferenceEquals(loginTask.GetValue(harness.Commands), canceledSignIn))
                loginTask.SetValue(harness.Commands, null);
        }
    }

    internal static async Task<CommandRequest> SignInRequestAsync(SocketCommandInterface commands, string command,
        string username = "saved-user", string refreshToken = "saved-token")
    {
        if (command == "login") return new CommandRequest { Id = "sign-in", Type = command };

        var challenge = Assert.IsType<CredentialChallenge>(
            (await InvokeAsync(commands, new CommandRequest { Id = "challenge", Type = "get-auto-login-challenge" })).Data);
        // The shared helper encrypts for the current credential challenge, so that challenge takes the id and the key
        // the daemon sent for the saved login.
        SecureCredentialExchange.CreateChallenge("auto-login");
        object current = typeof(SecureCredentialExchange)
            .GetField("_currentChallenge", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        PrivateField(current, "_challengeId").SetValue(current, challenge.ChallengeId);
        PrivateField(current, "_serverPublicKey").SetValue(current, System.Convert.FromBase64String(challenge.ServerPublicKey));
        EncryptedCredentialResponse credential = PhoneApprovalCodeTests.EncryptForCurrentChallenge(challenge.ChallengeId,
            JsonSerializer.Serialize(new AutoLoginCredentials { Username = username, RefreshToken = refreshToken },
                DaemonSerializationContext.Default.AutoLoginCredentials));
        return new CommandRequest
        {
            Id = "sign-in",
            Type = command,
            Parameters = new()
            {
                ["challengeId"] = credential.ChallengeId,
                ["clientPublicKey"] = credential.ClientPublicKey,
                ["encryptedCredential"] = credential.EncryptedCredential,
                ["nonce"] = credential.Nonce,
                ["tag"] = credential.Tag
            }
        };
    }
}
