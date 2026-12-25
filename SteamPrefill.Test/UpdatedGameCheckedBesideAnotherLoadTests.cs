using System.Collections.Concurrent;
using System.Reflection;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class UpdatedGameCheckedBesideAnotherLoadTests
{
    private const uint GameId = 4500;
    private const uint DepotId = GameId + 1;

    // Only bounds a wait when a changed flow never reaches the step the test waits on; every order is set by gates.
    private static readonly TimeSpan StepBound = TimeSpan.FromSeconds(10);

    public enum Reader
    {
        CacheCheck,
        Estimate
    }

    public enum Order
    {
        ReaderDuringLibraryLoad,
        LibraryLoadDuringReader,
        ReaderAfterLibraryLoad
    }

    // A game loaded earlier in the sign-in gets a new manifest on Steam.  A cache check or an estimate then names the
    // manifest the cache holds, which is the old one, while the game list loads.  In every order of the two, the
    // reader reads the game's metadata again and reports the game as needing its update.
    [Theory(Timeout = 60_000)]
    [InlineData(Reader.CacheCheck, Order.ReaderDuringLibraryLoad)]
    [InlineData(Reader.CacheCheck, Order.LibraryLoadDuringReader)]
    [InlineData(Reader.CacheCheck, Order.ReaderAfterLibraryLoad)]
    [InlineData(Reader.Estimate, Order.ReaderDuringLibraryLoad)]
    [InlineData(Reader.Estimate, Order.LibraryLoadDuringReader)]
    [InlineData(Reader.Estimate, Order.ReaderAfterLibraryLoad)]
    public async Task GameUpdatedOnSteam_IsNotReportedCachedBesideALibraryLoad(Reader reader, Order order)
    {
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: _ => Task.FromResult(OneChunkManifest()));
        harness.Pics!.AddGame(GameId);

        var detailLoads = typeof(SteamManager).GetField("_detailLoads", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var hold = new FirstLookupHold(() => (int)detailLoads.GetValue(harness.Manager)!);
        typeof(AppInfoHandler).GetField("<LoadedAppInfos>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(harness.Catalog, new ConcurrentDictionary<uint, AppInfo>(hold));

        // Earlier in the sign-in: the game list loads the game with the manifest Steam has now.
        await harness.Manager.GetAllAvailableAppsAsync();
        var cachedManifest = harness.Catalog.LoadedAppInfos[GameId].Depots.Single().ManifestId!.Value;

        // Steam publishes a new manifest for the game.
        harness.Pics.AddGame(GameId);

        Task<List<AppInfo>> Library() => Task.Run(() =>
        {
            FirstLookupHold.Actor.Value = FirstLookupHold.LibraryActor;
            return harness.Manager.GetAllAvailableAppsAsync();
        });

        Task<(bool UpToDate, string Answer)> Read() => Task.Run(async () =>
        {
            FirstLookupHold.Actor.Value = FirstLookupHold.ReaderActor;
            var cached = new List<CachedDepotInput> { new() { AppId = GameId, DepotId = DepotId, ManifestId = cachedManifest } };
            if (reader == Reader.Estimate)
            {
                var status = (await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { GameId }, cached)).Single();
                return (status.IsUpToDate, $"IsUpToDate={status.IsUpToDate}, DownloadSize={status.DownloadSize}");
            }
            var result = await harness.Manager.CheckCacheStatusAsync(
                cached,
                appIds: new List<uint> { GameId },
                scope: new List<CacheAppScope> { new() { AppId = GameId, Authority = CacheAuthority.Snapshot } },
                version: 2);
            var app = result.Apps.Single();
            return (app.IsUpToDate, $"Outcome={app.Outcome}, Reason={app.Reason}, IsUpToDate={app.IsUpToDate}");
        });

        Task<(bool UpToDate, string Answer)> reading;
        Task<List<AppInfo>>? library = null;
        try
        {
            switch (order)
            {
                case Order.ReaderDuringLibraryLoad:
                    hold.HoldFirstLookup(FirstLookupHold.LibraryActor);
                    library = Library();
                    await Record.ExceptionAsync(() => hold.Entered.Task.WaitAsync(StepBound));
                    Assert.True(hold.Entered.Task.IsCompleted, "the library load never reached its lookup of the game");
                    reading = Read();
                    // A reader that waits for the library load to end is let through once this bound runs out.
                    await Record.ExceptionAsync(() => reading.WaitAsync(StepBound));
                    hold.Release.TrySetResult();
                    await library.WaitAsync(StepBound);
                    break;
                case Order.LibraryLoadDuringReader:
                    hold.HoldFirstLookup(FirstLookupHold.ReaderActor);
                    reading = Read();
                    await Record.ExceptionAsync(() => hold.Entered.Task.WaitAsync(StepBound));
                    Assert.True(hold.Entered.Task.IsCompleted, "the reader never reached its lookup of the game");
                    library = Library();
                    // A library load that waits for the reader to end is let through once this bound runs out.
                    await Record.ExceptionAsync(() => library.WaitAsync(StepBound));
                    hold.Release.TrySetResult();
                    break;
                default:
                    library = Library();
                    await library.WaitAsync(StepBound);
                    reading = Read();
                    break;
            }

            var (upToDate, answer) = await reading.WaitAsync(StepBound);
            Assert.True(hold.GaveUp == null, $"{reader}, {order}: a gate wait ran out ({hold.GaveUp}), so the case did not order its steps");
            Assert.False(upToDate,
                $"{reader}, {order}: game {GameId} has a new manifest on Steam, but the answer for depot {DepotId} "
                + $"with the old manifest {cachedManifest} was {answer}, so the game is reported cached");
        }
        finally
        {
            hold.Release.TrySetResult();
            if (library != null) await Record.ExceptionAsync(() => library.WaitAsync(StepBound));
        }
    }

    // The stored record of the last download only sizes an update, so a record that cannot be read leaves the update
    // proven and without a size.  The record is a link to itself, which fails every open of it.  The manifest is sent
    // between the check of the record and the sizing.  Version 1 reads the record only for the sizing.
    [Theory(Timeout = 60_000)]
    [InlineData(2, false)]
    [InlineData(2, true)]
    [InlineData(1, true)]
    public async Task UpdateWhoseStoredRecordCannotBeRead_IsStillReportedAsOutdated(int version, bool refusedWhileSizing)
    {
        if (System.OperatingSystem.IsWindows()) return;

        string record = string.Empty;
        void RefuseRecord()
        {
            File.Delete(record);
            File.CreateSymbolicLink(record, record);
        }
        using var harness = new ManagerHarness(manifestDownload: _ =>
        {
            RefuseRecord();
            return Task.FromResult(OneChunkManifest());
        });
        uint depotId = harness.AddOutdatedGame(GameId, AppConfig.DefaultCacheGeneration);
        string root = (string)DaemonReliabilityTests.PrivateField(harness.Baselines, "_root").GetValue(harness.Baselines)!;
        record = Path.Combine(root, AppConfig.DefaultCacheGeneration, $"{depotId}.bin");
        if (!refusedWhileSizing) RefuseRecord();

        CacheStatusResult check = version == 2
            ? await harness.CheckOutdatedAsync([GameId], DateTimeOffset.UtcNow.AddMinutes(1), AppConfig.DefaultCacheGeneration)
            : await harness.Manager.CheckCacheStatusAsync([new CachedDepotInput { AppId = GameId, DepotId = depotId, ManifestId = 1 }], appIds: [GameId]);

        Assert.Equal(refusedWhileSizing, harness.ManifestRequested.Task.IsCompleted);
        AppCacheStatus app = Assert.Single(check.Apps);

        // The answer of version 1 has no outcome.
        Assert.Equal((version == 2 ? CacheOutcome.Outdated : null, null, false, 0L), (app.Outcome, app.Reason, app.IsUpToDate, app.DownloadSize));
        Assert.Equal(depotId, Assert.Single(app.OutdatedDepots).DepotId);
    }

    // Compares the app ids of the handler's loaded apps.  The first lookup of the game by the chosen actor, made after
    // a metadata load is counted in the manager's detail loads, signals Entered and waits there until Release.  The
    // lookup is a plain dictionary read, so the held actor holds no lock and no Steam request.
    private sealed class FirstLookupHold(Func<int> detailLoads) : IEqualityComparer<uint>
    {
        internal const string LibraryActor = "library";
        internal const string ReaderActor = "reader";

        internal static readonly AsyncLocal<string?> Actor = new();

        private string? _heldActor;
        private int _held;

        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        // Set when the hold ran out instead of being released, so the case never reached the step it orders.
        internal string? GaveUp { get; private set; }

        internal void HoldFirstLookup(string actor) => _heldActor = actor;

        public bool Equals(uint x, uint y) => x == y;

        public int GetHashCode(uint obj)
        {
            if (obj == GameId && _heldActor != null && Actor.Value == _heldActor && detailLoads() > 0
                && Interlocked.Exchange(ref _held, 1) == 0)
            {
                Entered.TrySetResult();
                if (!Release.Task.Wait(StepBound)) GaveUp = "the held actor was never released";
            }
            return obj.GetHashCode();
        }
    }
}
