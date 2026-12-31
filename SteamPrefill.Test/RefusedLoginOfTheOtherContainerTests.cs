using System.Text.Json;
using SteamKit2;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;

namespace SteamPrefill.Test;

/// <summary>
/// Two containers share one login folder. Steam refuses the login this one has loaded, and a person has signed in in the
/// other one since. The refusal is about the earlier login only, so the new one stays and is used next.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class RefusedLoginOfTheOtherContainerTests : IDisposable
{
    private const string User = "saved-user";

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    // The other container saves its login while Steam still thinks about the earlier one, or after the refusal. The second
    // order passes with the released daemon too.
    [Theory(Timeout = 60_000)]
    [InlineData(true, User)]
    [InlineData(true, "other-user")]
    [InlineData(false, User)]
    [InlineData(false, "other-user")]
    public async Task ARefusalLeavesTheLoginThatTheOtherContainerSavedAsync(bool savedBeforeTheAnswer, string signedIn)
    {
        string earlier = StoredLoginTests.Token(30);
        string newer = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, earlier);
        int logons = 0;
        await using var steam = new SteamOnThisMachine
        {
            CheckLogonAsync = () =>
            {
                if (Interlocked.Increment(ref logons) > 1) { return Task.FromResult(EResult.OK); }
                if (savedBeforeTheAnswer) { Load().SetCredentialsFromToken(signedIn, newer); }
                return Task.FromResult(EResult.Revoked);
            }
        };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        _ = steam.AnswerNextSignIn(daemon.Commands);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "errorCode") != null);
        if (!savedBeforeTheAnswer) { Load().SetCredentialsFromToken(signedIn, newer); }

        UserAccountStore kept = Load();
        Assert.Equal((signedIn, newer), (kept.CurrentUsername, kept.AccessToken));

        // The next Log in signs in with that login and asks the person for nothing.
        _ = steam.AnswerNextSignIn(daemon.Commands);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "state") == "logged-in");
        JsonElement status = await daemon.StatusAsync();

        Assert.True(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        Assert.Equal([earlier, newer], steam.Logons);
        Assert.Empty(daemon.Questions);
        Assert.Equal(newer, Load().AccessToken);
    }

    // Passes with the released daemon too: nobody else signed in, so the refused login is gone and the person is asked.
    [Fact(Timeout = 60_000)]
    public async Task ARefusedLoginThatIsStillTheOneInTheFileIsNotSentAgainAsync()
    {
        string refused = StoredLoginTests.Token(30);
        Load().SetCredentialsFromToken(User, refused);
        await using var steam = new SteamOnThisMachine { CheckLogonAsync = () => Task.FromResult(EResult.Revoked) };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        _ = steam.AnswerNextSignIn(daemon.Commands);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "errorCode") != null);

        Assert.True(string.IsNullOrEmpty(Load().AccessToken), "the refused login is still in the file");
        _ = steam.AnswerNextSignIn(daemon.Commands);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForQuestionAsync(0);

        Assert.Equal([refused], steam.Logons);
    }
}
