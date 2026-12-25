using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test
{
    /// <summary>
    /// A cancel-login clears the pending credential request on another thread. Each test lands that cancel at one point
    /// inside the socket auth through its own log line, which it writes at that point, so the timing is fixed.
    /// </summary>
    // The account file and the challenge being answered belong to the whole process.
    [Collection("SteamAccountFile")]
    public sealed class CredentialCancelRaceTests
    {
        public enum Question
        {
            Username,
            Password,
            EmailCode,
            AppCode,
            Phone
        }

        // A question that outlives its sign-in holds the next one back until its own five minutes are over.
        [Theory(Timeout = 60_000)]
        [InlineData(Question.Username, "username")]
        [InlineData(Question.Password, "password")]
        [InlineData(Question.EmailCode, "steamguard")]
        [InlineData(Question.AppCode, "2fa")]
        [InlineData(Question.Phone, "device-confirmation")]
        public async Task ACanceledSignInEndsItsQuestionAndTheNextOneAsksAtOnce(Question question, string challengeType)
        {
            // Without a saved login a sign-in asks for the name and the password before it connects to Steam.
            using var emptyConfig = new SavedLoginOutlivesRefusedReadsTests();
            var progress = new CallbackProgress();
            await using var server = new SocketServer(Path.Combine(Path.GetTempPath(), $"steam-auth-race-{Guid.NewGuid():N}.sock"));
            using var auth = new SocketAuthProvider(server, progress);
            var challenges = new Queue<(string Type, string Id)>();
            progress.LogReceived += (_, message) =>
            {
                System.Text.RegularExpressions.Match sent = PhoneApprovalCodeTests.ChallengeSent.Match(message);
                if (!sent.Success) return;
                lock (challenges) challenges.Enqueue((sent.Groups[1].Value, sent.Groups[2].Value));
            };
            using var cancellation = new CancellationTokenSource();
            using var session = new Steam3Session(new TestConsole(), auth);
            var authenticator = new SecureSteamAuthenticator(auth, cancellation.Token);

            Task signIn = question switch
            {
                Question.EmailCode => authenticator.GetEmailCodeAsync("user@example.com", previousCodeWasIncorrect: false),
                Question.AppCode => authenticator.GetDeviceCodeAsync(previousCodeWasIncorrect: false),
                Question.Phone => authenticator.AcceptDeviceConfirmationAsync(),
                _ => session.LoginToSteamAsync(cancellation.Token)
            };
            if (question == Question.Password)
            {
                string? username = await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "username");
                Assert.True(auth.ReceiveCredential(PhoneApprovalCodeTests.EncryptForCurrentChallenge(username!, "user")));
            }
            Assert.True(await PhoneApprovalCodeTests.NextChallengeAsync(challenges, challengeType) is not null, $"the sign-in never asked for {challengeType}");

            using var next = new Steam3Session(new TestConsole(), auth);
            using var nextCancellation = new CancellationTokenSource();
            Task? nextSignIn = null;
            try
            {
                cancellation.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => signIn.WaitAsync(TimeSpan.FromSeconds(5)));

                nextSignIn = next.LoginToSteamAsync(nextCancellation.Token);
                Assert.True(await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "username") is not null,
                    $"the sign-in that waited for {challengeType} was canceled, and the next one did not ask for the name within ten seconds");
            }
            finally
            {
                nextCancellation.Cancel();
                auth.CancelPendingRequest();
                if (nextSignIn != null) await Record.ExceptionAsync(() => nextSignIn.WaitAsync(TimeSpan.FromSeconds(5)));
            }
        }

        [Fact]
        public async Task ACancelBetweenTheCheckAndTheUseOfACredentialEndsTheRequest()
        {
            var progress = new CallbackProgress();
            await using var server = new SocketServer(Path.Combine(Path.GetTempPath(), $"steam-auth-race-{Guid.NewGuid():N}.sock"));
            using var auth = new SocketAuthProvider(server, progress);
            var request = auth.GetUsernameAsync();
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (auth.CurrentChallengeId is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }
            var challengeId = auth.CurrentChallengeId;
            Assert.NotNull(challengeId);

            // The socket auth logs at Debug after its checks and before it hands the credential over.
            progress.LogReceived += (level, _) =>
            {
                if (level == LogLevel.Debug) auth.CancelPendingRequest();
            };

            Assert.Null(Record.Exception(() => auth.ReceiveCredential(new EncryptedCredentialResponse { ChallengeId = challengeId! })));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        }

        [Fact]
        public async Task ACancelWhileTheChallengeIsSentEndsTheRequest()
        {
            var progress = new CallbackProgress();
            await using var server = new SocketServer(Path.Combine(Path.GetTempPath(), $"steam-auth-race-{Guid.NewGuid():N}.sock"));
            using var auth = new SocketAuthProvider(server, progress);
            // The socket auth's first Info line is written just before it sends the challenge.
            var canceled = false;
            progress.LogReceived += (level, _) =>
            {
                if (level != LogLevel.Info || canceled) return;
                canceled = true;
                auth.CancelPendingRequest();
            };

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => auth.GetUsernameAsync());
        }

        [Fact]
        public async Task AClearOfThePinnedCredentialWaitsWhileItIsInUse()
        {
            var progress = new CallbackProgress();
            await using var server = new SocketServer(Path.Combine(Path.GetTempPath(), $"steam-auth-race-{Guid.NewGuid():N}.sock"));
            using var auth = new SocketAuthProvider(server, progress);
            using var cleared = new ManualResetEventSlim();
            progress.LogReceived += (_, message) =>
            {
                if (message == "Pending credential request canceled") cleared.Set();
            };
            // The test holds the lock a credential store holds while it swaps the pinned credential.
            var pinned = typeof(SocketAuthProvider)
                .GetField("_pinnedLock", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
                .GetValue(auth)!;

            Task cancel;
            Monitor.Enter(pinned);
            try
            {
                cancel = Task.Run(auth.CancelPendingRequest);
                Assert.False(cleared.Wait(TimeSpan.FromMilliseconds(300)));
            }
            finally
            {
                Monitor.Exit(pinned);
            }

            await cancel.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(cleared.IsSet);
        }
    }
}
