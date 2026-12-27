using System.Text.Json;
using SteamKit2;
using SteamPrefill.Api;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>
/// A failed sign-in names its reason in the state the daemon pushes. A manager that reads the status before that push
/// arrives needs the same reason in the status answer, until the next sign-in begins.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class SignInReasonInStatusTests : IDisposable
{
    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();

    public void Dispose() => _emptyConfig.Dispose();

    [Theory(Timeout = 60_000)]
    [InlineData("login-file-unreadable")]
    [InlineData("too-many-attempts")]
    public async Task TheStatusAnswerNamesWhyTheSignInFailedUntilTheNextOneBeginsAsync(string reason)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var commands = new SocketCommandInterface(0);
        var auth = (SocketAuthProvider)DaemonReliabilityTests.PrivateField(commands, "_authProvider").GetValue(commands)!;
        if (reason == "login-file-unreadable")
        {
            SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", "saved-token");
            SavedLoginOutlivesRefusedReadsTests.RefuseFolder();
            try
            {
                await LogInAsync(commands);
                await SignInEndsAsync(commands);
            }
            finally
            {
                SavedLoginOutlivesRefusedReadsTests.OpenFolder();
            }
            File.Delete(SteamPrefill.Settings.AppConfig.AccountSettingsStorePath);
        }
        else
        {
            await LogInAsync(commands);
            await FailTheQuestionAsync(auth, new SteamKit2.Authentication.AuthenticationException("refused", EResult.RateLimitExceeded));
            await SignInEndsAsync(commands);
        }

        JsonElement failed = await ReadStatusAsync(commands);

        Assert.False(failed.GetProperty("isLoggingIn").GetBoolean());
        Assert.True(NamesReason(failed, reason),
            $"the sign-in failed with {reason}, and the status answer does not say so: {failed.GetRawText()}");
        // The manager reads a pushed reason under this name and ends the sign-in that runs at that moment.
        Assert.Null(SavedLoginFileTests.Text(failed, "reasonCode"));

        await LogInAsync(commands);
        await ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null);
        JsonElement next = await ReadStatusAsync(commands);
        Assert.True(next.GetProperty("isLoggingIn").GetBoolean());
        Assert.False(NamesReason(next, reason),
            $"the status answer of a new sign-in still names the failure of the one before it: {next.GetRawText()}");
    }

    [Fact(Timeout = 60_000)]
    public async Task LogoutClearsTheSignInFailureFromTheStatusAnswerAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var commands = new SocketCommandInterface(0);
        SavedLoginOutlivesRefusedReadsTests.Load().SetCredentialsFromToken("saved-user", "saved-token");
        SavedLoginOutlivesRefusedReadsTests.RefuseFolder();
        try
        {
            await LogInAsync(commands);
            await SignInEndsAsync(commands);
        }
        finally
        {
            SavedLoginOutlivesRefusedReadsTests.OpenFolder();
        }

        JsonElement failed = await ReadStatusAsync(commands);
        Assert.False(failed.GetProperty("isLoggingIn").GetBoolean());
        Assert.Equal("login-file-unreadable", SavedLoginFileTests.Text(failed, "signInFailure"));

        CommandResponse logout = await ConcurrentPrefillTests.InvokeAsync(
            commands,
            new CommandRequest { Id = "logout", Type = "logout" });
        Assert.True(logout.Success, logout.Error);

        JsonElement afterLogout = await ReadStatusAsync(commands);
        Assert.Null(SavedLoginFileTests.Text(afterLogout, "signInFailure"));
        Assert.False(NamesReason(afterLogout, "login-file-unreadable"),
            $"the status answer after logout still names the earlier sign-in failure: {afterLogout.GetRawText()}");
    }

    internal static Task LogInAsync(SocketCommandInterface commands) =>
        ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "login", Type = "login" });

    /// <summary>Waits until the sign-in asks its question, and ends that question with the refusal.</summary>
    internal static async Task FailTheQuestionAsync(SocketAuthProvider auth, Exception refusal)
    {
        await ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null);
        var question = (TaskCompletionSource<EncryptedCredentialResponse>)
            DaemonReliabilityTests.PrivateField(auth, "_pendingCredential").GetValue(auth)!;
        question.SetException(refusal);
    }

    internal static Task SignInEndsAsync(SocketCommandInterface commands) =>
        ((Task)DaemonReliabilityTests.PrivateField(commands, "_loginTask").GetValue(commands)!).WaitAsync(TimeSpan.FromSeconds(20));

    /// <summary>The data of the status answer as a manager reads it.</summary>
    private static async Task<JsonElement> ReadStatusAsync(SocketCommandInterface commands)
    {
        CommandResponse answer = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "status", Type = "status" });
        using JsonDocument text = JsonDocument.Parse(
            JsonSerializer.Serialize(answer, DaemonSerializationContext.Default.CommandResponse));
        return text.RootElement.GetProperty("data").Clone();
    }

    private static bool NamesReason(JsonElement status, string reason) => status.EnumerateObject()
        .Any(field => field.Value.ValueKind == JsonValueKind.String && field.Value.GetString() == reason);
}
