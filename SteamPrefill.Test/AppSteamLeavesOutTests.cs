using System.Reflection;
using Spectre.Console.Testing;
using SteamPrefill.Handlers.Steam;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class AppSteamLeavesOutTests
{
    private const uint ListedAppId = 222;
    private const uint UnlistedAppId = 333;

    // Steam answers a details request and leaves the app out of its answer.  Asking again on the account chain gets the
    // same answer and holds the chain for every other caller, so the app's details are asked for once, and the read
    // fails instead of returning an app.
    [Fact(Timeout = 60_000)]
    public async Task AppSteamLeavesOut_IsAskedForOnceAndFails()
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var pics = new PicsCatalog(session);
        pics.AddGame(ListedAppId);
        var handler = pics.CreateHandler(new TestConsole());

        var failure = await Record.ExceptionAsync(() => handler.GetAppInfoAsync(UnlistedAppId));

        var asked = pics.TokenRequests.Count(request => request.Contains(UnlistedAppId));
        Assert.True(failure != null && asked == 1,
            $"an app Steam left out of its answer was asked for {asked} times on the account chain, and the read ended "
            + (failure == null ? "with an app" : $"with {failure.GetType().Name}: {failure.Message}"));
    }
}
