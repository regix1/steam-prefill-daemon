using System.Text.Json;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// The person sees until when a question can be answered. A code typed just before that still goes to Steam, and Steam gets
/// its time to check it. The questions here are shown for two seconds.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class CodeTypedAtTheLastMomentTests : IDisposable
{
    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public CodeTypedAtTheLastMomentTests() => SecureCredentialExchange.ChallengeLifetime = TimeSpan.FromSeconds(2);

    public void Dispose()
    {
        PhoneApprovalCodeTests.ShowEveryQuestionForItsUsualTime();
        _emptyConfig.Dispose();
    }

    [Theory(Timeout = 60_000)]
    [InlineData("the code")]
    [InlineData("the code after a wrong one")]
    [InlineData("the code beside the phone approval")]
    public async Task ACodeTypedJustBeforeItsQuestionRunsOutSignsInAsync(string typed)
    {
        bool onThePhone = typed == "the code beside the phone approval";
        int wrongCodes = typed == "the code after a wrong one" ? 1 : 0;
        await using var steam = new SteamOnThisMachine
        {
            Guard = onThePhone
                ? EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceConfirmation
                : EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceCode,
            CheckCodeAsync = async number =>
            {
                if (number <= wrongCodes)
                {
                    return EResult.TwoFactorCodeMismatch;
                }
                // Longer than the question was shown.
                await Task.Delay(TimeSpan.FromSeconds(3));
                return EResult.OK;
            }
        };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        _ = steam.AnswerNextSignIn(daemon.Commands);
        JsonElement question = await daemon.LogInAsync("typed-user");
        if (onThePhone || wrongCodes > 0)
        {
            ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(question, "first"));
            question = await daemon.WaitForQuestionAsync(3);
        }
        Assert.Equal("2fa", SavedLoginFileTests.Text(question, "credentialType"));

        await Task.Delay(ExpiresAt(question) - TimeSpan.FromMilliseconds(300) - DateTime.UtcNow);
        ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(question, "ABCDE"));

        JsonElement ended = await daemon.WaitForStatusAsync(status => !ConnectedDaemon.Flag(status, "isLoggingIn"));
        Assert.True(ConnectedDaemon.Flag(ended, "isLoggedIn"), ended.GetRawText());
        Assert.Equal(wrongCodes + 1, steam.CodesSent);
    }

    [Fact]
    public void SteamHasHalfAMinuteForACodeTypedAtTheLastMoment()
        => Assert.Equal(TimeSpan.FromSeconds(30), Steam3Session.CodeAnswerTime);

    // Without a phone approval the sign-in is over with its question. With one it waits a little longer for the phone.
    [Theory(Timeout = 60_000)]
    [InlineData(EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceCode)]
    [InlineData(EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceConfirmation)]
    public async Task ASignInNobodyAnswersEndsSoonAfterItsLastQuestionAsync(EAuthSessionGuardType guard)
    {
        Steam3Session.CodeAnswerTime = TimeSpan.FromSeconds(1);
        await using var steam = new SteamOnThisMachine { Guard = guard };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        _ = steam.AnswerNextSignIn(daemon.Commands);
        JsonElement question = await daemon.LogInAsync("typed-user");
        if (guard == EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceConfirmation)
        {
            ConnectedDaemon.AssertSuccess(await daemon.AnswerAsync(question, "confirm"));
            question = await daemon.WaitForQuestionAsync(3);
            await Task.Delay(ExpiresAt(question) + TimeSpan.FromMilliseconds(200) - DateTime.UtcNow);
            Assert.False(ConnectedDaemon.Flag(await daemon.AnswerAsync(question, "ABCDE"), "success"), "a code was taken too late");
        }

        await daemon.WaitForStatusAsync(status => !ConnectedDaemon.Flag(status, "isLoggingIn"));
        TimeSpan late = DateTime.UtcNow - ExpiresAt(question);
        Assert.InRange(late, TimeSpan.Zero, TimeSpan.FromSeconds(2));
        JsonElement ended = await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "state") == "awaiting-login");
        Assert.Equal("Steam sign-in did not complete. Sign in again.", SavedLoginFileTests.Text(ended, "message"));
        Assert.Equal(0, steam.CodesSent);
        Assert.Empty(steam.Logons);
    }

    private static DateTime ExpiresAt(JsonElement question) => question.GetProperty("expiresAt").GetDateTime();
}
