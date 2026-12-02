using System.Collections.Concurrent;
using System.Reflection;
using Spectre.Console.Testing;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class AppRemovedWhileItsDetailsLoadTests
{
    private const uint AppId = 222;

    public enum Removal
    {
        BeforeTheRead,
        WhileSteamAnswers,
        AfterTheAppIsStored
    }

    // A cache check invalidates an app while a prefill reads that app's details.  Wherever the removal lands, Steam
    // still lists the app, so the reader gets it.
    [Theory(Timeout = 60_000)]
    [InlineData(Removal.BeforeTheRead)]
    [InlineData(Removal.WhileSteamAnswers)]
    [InlineData(Removal.AfterTheAppIsStored)]
    public async Task AppInvalidatedWhileItsDetailsLoad_IsStillReturned(Removal removal)
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var pics = new PicsCatalog(session);
        pics.AddGame(AppId);
        var handler = pics.CreateHandler(new TestConsole());
        var keys = new RemoveOnceStored(handler);
        typeof(AppInfoHandler).GetField("<LoadedAppInfos>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(handler, new ConcurrentDictionary<uint, AppInfo>(keys));

        AppInfo? app = null;
        Exception? failure;
        switch (removal)
        {
            case Removal.BeforeTheRead:
                await handler.GetAppInfoAsync(AppId);
                handler.InvalidateApps(new List<uint> { AppId });
                failure = await Record.ExceptionAsync(async () => app = await handler.GetAppInfoAsync(AppId));
                break;
            case Removal.WhileSteamAnswers:
                pics.HoldWhenRequested(AppId);
                var read = handler.GetAppInfoAsync(AppId);
                await pics.Held.Task;
                handler.InvalidateApps(new List<uint> { AppId });
                pics.Release.TrySetResult();
                failure = await Record.ExceptionAsync(async () => app = await read);
                break;
            default:
                keys.Armed = true;
                failure = await Record.ExceptionAsync(async () => app = await handler.GetAppInfoAsync(AppId));
                break;
        }

        Assert.True(failure == null && app?.AppId == AppId,
            $"an app a cache check invalidated ({removal}) was not returned to the prefill reading it: "
            + $"{failure?.GetType().Name}: {failure?.Message}");
    }

    // Compares the app ids of the handler's loaded apps.  Once armed, the first lookup of the app after the app was
    // stored runs the handler's own InvalidateApps before the lookup reads, which is a cache check landing between the
    // store and the read.  It removes the app once, as one cache check does.
    private sealed class RemoveOnceStored(AppInfoHandler handler) : IEqualityComparer<uint>
    {
        private bool _removing;

        internal bool Armed { get; set; }

        public bool Equals(uint x, uint y) => x == y;

        public int GetHashCode(uint obj)
        {
            if (obj == AppId && Armed && !_removing)
            {
                _removing = true;
                try
                {
                    if (handler.LoadedAppInfos.ContainsKey(AppId))
                    {
                        Armed = false;
                        handler.InvalidateApps(new List<uint> { AppId });
                    }
                }
                finally
                {
                    _removing = false;
                }
            }
            return obj.GetHashCode();
        }
    }
}
