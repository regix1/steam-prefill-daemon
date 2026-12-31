using System.Text.Json;
using SteamKit2;
using SteamPrefill.Api;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;

namespace SteamPrefill.Test;

/// <summary>
/// Steam refuses a sign-in, and the message about it does not arrive. The status says the same as that message, for as long
/// as the refused sign-in is the last one.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class RefusedSignInTextTests : IDisposable
{
    private const string Field = "signInFailureMessage";
    private const string Person = "saved-user";

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private readonly string _token = StoredLoginTests.Token(30);

    public void Dispose() => _emptyConfig.Dispose();

    // The daemon ends the sign-in and stores its text in several steps, so the first answer after the end counts.
    [Theory(Timeout = 60_000)]
    [InlineData("login", EResult.Revoked)]
    [InlineData("login", EResult.RateLimitExceeded)]
    [InlineData("provide-auto-login", EResult.Revoked)]
    [InlineData("provide-auto-login", EResult.RateLimitExceeded)]
    public async Task TheFirstStatusAfterARefusalHasTheTextOfTheMessageAsync(string command, EResult answer)
    {
        await using var steam = new SteamOnThisMachine { CheckLogonAsync = () => Task.FromResult(answer) };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();

        JsonElement status = await FailAsync(daemon, steam, command);
        JsonElement pushed = await daemon.WaitForStateAsync(state => SavedLoginFileTests.Text(state, "errorCode") == "login-failed");

        string? text = SavedLoginFileTests.Text(pushed, "message");
        Assert.False(string.IsNullOrEmpty(text));
        Assert.Equal(text, SavedLoginFileTests.Text(status, Field));
        Assert.All([Person, _token, "password"], secret => Assert.DoesNotContain(secret, text!, StringComparison.Ordinal));
    }

    // Many sign-ins in a row, each of them read as soon as it has ended.
    [Fact(Timeout = 60_000)]
    public async Task EveryRefusedSignInLeavesItsTextAsync()
    {
        await using var steam = new SteamOnThisMachine { CheckLogonAsync = () => Task.FromResult(EResult.Revoked) };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        var texts = new List<string?>();
        for (int attempt = 0; attempt < 10; attempt++)
        {
            texts.Add(SavedLoginFileTests.Text(await FailAsync(daemon, steam, "login"), Field));
        }

        Assert.DoesNotContain(null, texts);
        Assert.Single(texts.Distinct());
    }

    // The next sign-in waits for the person. The text is gone from its start and does not come back after its end.
    [Theory(Timeout = 60_000)]
    [InlineData("cancel-login")]
    [InlineData("logout")]
    public async Task TheTextIsGoneOnceTheNextSignInStartsAsync(string ending)
    {
        await using var steam = new SteamOnThisMachine { CheckLogonAsync = () => Task.FromResult(EResult.Revoked) };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        JsonElement failed = await FailAsync(daemon, steam, "login");
        Assert.False(string.IsNullOrEmpty(SavedLoginFileTests.Text(failed, Field)), $"the status does not say why the sign-in ended: {failed.GetRawText()}");

        _ = steam.AnswerNextSignIn(daemon.Commands);
        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("login").WaitAsync(ConnectedDaemon.Limit));
        await daemon.WaitForQuestionAsync(0);
        JsonElement next = await daemon.StatusAsync();
        Assert.True(ConnectedDaemon.Flag(next, "isLoggingIn"), next.GetRawText());
        Assert.Null(SavedLoginFileTests.Text(next, Field));

        ConnectedDaemon.AssertSuccess(await daemon.SendAsync(ending).WaitAsync(ConnectedDaemon.Limit));

        JsonElement ended = await daemon.WaitForStatusAsync(status => !ConnectedDaemon.Flag(status, "isLoggingIn"));
        Assert.Null(SavedLoginFileTests.Text(ended, Field));
    }

    [Fact(Timeout = 60_000)]
    public async Task TheTextIsGoneAfterALogOutAsync()
    {
        await using var steam = new SteamOnThisMachine { CheckLogonAsync = () => Task.FromResult(EResult.Revoked) };
        await using ConnectedDaemon daemon = await ConnectedDaemon.StartAsync();
        JsonElement failed = await FailAsync(daemon, steam, "login");
        Assert.False(string.IsNullOrEmpty(SavedLoginFileTests.Text(failed, Field)), $"the status does not say why the sign-in ended: {failed.GetRawText()}");

        ConnectedDaemon.AssertSuccess(await daemon.SendAsync("logout").WaitAsync(ConnectedDaemon.Limit));

        Assert.Null(SavedLoginFileTests.Text(await daemon.StatusAsync(), Field));
    }

    // A login in the file or of the manager, which Steam refuses. Returns the first status that says no sign-in runs.
    private async Task<JsonElement> FailAsync(ConnectedDaemon daemon, SteamOnThisMachine steam, string command)
    {
        int refused = steam.Logons.Count;
        _ = SignInKeptInMemoryTests.AnswerSavedLoginAsync(daemon.Commands, steam);
        if (command == "login")
        {
            Load().SetCredentialsFromToken(Person, _token);
            ConnectedDaemon.AssertSuccess(await daemon.SendAsync(command).WaitAsync(ConnectedDaemon.Limit));
        }
        else
        {
            // Answered when the sign-in is over.
            _ = daemon.SignInAsync(command, Person, _token);
        }
        // Only a sign-in that has begun sends its login to Steam.
        JsonElement status = await daemon.WaitForStatusAsync(
            answer => steam.Logons.Count > refused && !ConnectedDaemon.Flag(answer, "isLoggingIn"));
        Assert.False(ConnectedDaemon.Flag(status, "isLoggedIn"), status.GetRawText());
        return status;
    }
}
