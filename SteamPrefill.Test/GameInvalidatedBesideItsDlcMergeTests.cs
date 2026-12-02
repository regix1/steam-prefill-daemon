using System.Collections.Concurrent;
using System.Reflection;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class GameInvalidatedBesideItsDlcMergeTests
{
    private const uint GameId = 4300;
    private const uint DlcId = 4310;
    private const uint DlcDepotId = DlcId + 1;

    // Only bounds a wait when a changed flow never reaches the step the test waits on; every order is set by gates.
    private static readonly TimeSpan StepBound = TimeSpan.FromSeconds(10);

    public enum Pair
    {
        PrefillBesideCacheCheck,
        LibraryBesideCacheCheck,
        LibraryBesideEstimate
    }

    public enum Landing
    {
        BeforeTheLoad,
        AfterTheGameIsStored,
        AfterTheMerge
    }

    // A cache check or an estimate invalidates a game while a prefill or a library load reads it.  Wherever the
    // invalidate lands, the reader ends with the game's DLC depot, because the game still has that DLC on Steam.
    [Theory(Timeout = 60_000)]
    [InlineData(Pair.PrefillBesideCacheCheck, Landing.BeforeTheLoad)]
    [InlineData(Pair.PrefillBesideCacheCheck, Landing.AfterTheGameIsStored)]
    [InlineData(Pair.PrefillBesideCacheCheck, Landing.AfterTheMerge)]
    [InlineData(Pair.LibraryBesideCacheCheck, Landing.BeforeTheLoad)]
    [InlineData(Pair.LibraryBesideCacheCheck, Landing.AfterTheGameIsStored)]
    [InlineData(Pair.LibraryBesideCacheCheck, Landing.AfterTheMerge)]
    [InlineData(Pair.LibraryBesideEstimate, Landing.BeforeTheLoad)]
    [InlineData(Pair.LibraryBesideEstimate, Landing.AfterTheGameIsStored)]
    [InlineData(Pair.LibraryBesideEstimate, Landing.AfterTheMerge)]
    public async Task GameInvalidatedWhileItsDetailsLoad_KeepsItsDlcDepot(Pair pair, Landing landing)
    {
        var readerManifests = new ConcurrentBag<uint>();
        using var harness = new ManagerHarness(steamCatalog: true, manifestDownload: depot =>
        {
            if (!InvalidateGate.InWriter.Value) readerManifests.Add(depot.DepotId);
            return Task.FromResult(OneChunkManifest());
        });
        harness.Pics!.AddGameWithDlc(GameId, DlcId);

        Task Writer() => pair == Pair.LibraryBesideEstimate
            ? harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { GameId })
            : harness.Manager.CheckCacheStatusAsync(
                new List<CachedDepotInput>(),
                appIds: new List<uint> { GameId },
                scope: new List<CacheAppScope> { new() { AppId = GameId, Authority = CacheAuthority.Empty } },
                version: 2);

        var detailLoads = typeof(SteamManager).GetField("_detailLoads", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var gate = new InvalidateGate(harness.Catalog, landing, () => (int)detailLoads.GetValue(harness.Manager)!, Writer);
        typeof(AppInfoHandler).GetField("<LoadedAppInfos>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(harness.Catalog, new ConcurrentDictionary<uint, AppInfo>(gate));

        List<uint> depots;
        var outcome = "";
        try
        {
            if (pair == Pair.PrefillBesideCacheCheck)
            {
                var run = harness.PrefillRequest(await harness.StatusAsync(), GameId);
                var started = await InvokeAsync(harness.Commands, run);
                Assert.True(started.Success, started.Error);
                await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                outcome = ", and the run ended " + harness.Owner.GetOperation(run.Id)!.State;
                depots = readerManifests.Distinct().Order().ToList();
            }
            else
            {
                var library = await harness.Manager.GetAllAvailableAppsAsync();
                depots = library.Single(app => app.AppId == GameId).Depots.Select(depot => depot.DepotId).Order().ToList();
            }
        }
        finally
        {
            gate.ReaderDone.TrySetResult();
            if (gate.Writer != null) await Record.ExceptionAsync(() => gate.Writer.WaitAsync(TimeSpan.FromSeconds(30)));
        }

        Assert.True(gate.Writer != null, $"the {landing} step was never reached, so no invalidate ran beside the {pair} reader");
        Assert.True(gate.GaveUp == null, $"{pair}, {landing}: a gate wait ran out ({gate.GaveUp}), so the case did not order its steps");
        Assert.True(depots.Contains(DlcDepotId),
            $"{pair}: with the invalidate landing {landing}, game {GameId} ended with depots [{string.Join(", ", depots)}] "
            + $"and without its DLC depot {DlcDepotId}{outcome}");
    }

    // Compares the app ids of the handler's loaded apps.  When the reader first looks the game up at the landing step,
    // the gate starts the writer on its own flow and waits until the writer is past its invalidate step: its first
    // lookup of the game after it counted its load in the manager's detail loads, which comes after the invalidate
    // (or the decision to skip it) and before any request.  The writer waits there, outside the session lock its stored
    // lookups take, until the reader is done, so its own reload cannot hand the reader a merged game first.
    private sealed class InvalidateGate(AppInfoHandler handler, Landing landing, Func<int> detailLoads, Func<Task> startWriter)
        : IEqualityComparer<uint>
    {
        internal static readonly AsyncLocal<bool> InWriter = new();

        [ThreadStatic]
        private static bool _inside;

        private readonly TaskCompletionSource _writerPastInvalidate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _loadsBeforeWriter;
        private int _held;
        private int _fired;

        internal TaskCompletionSource ReaderDone { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Task? Writer { get; private set; }

        // Set when a gate wait ran out instead of being released, so the case never reached the step it orders.
        internal string? GaveUp { get; private set; }

        public bool Equals(uint x, uint y) => x == y;

        public int GetHashCode(uint obj)
        {
            if (obj != GameId || _inside) return obj.GetHashCode();
            _inside = true;
            try
            {
                if (InWriter.Value)
                {
                    if (detailLoads() > _loadsBeforeWriter && Interlocked.Exchange(ref _held, 1) == 0)
                    {
                        _writerPastInvalidate.TrySetResult();
                        if (!ReaderDone.Task.Wait(StepBound)) GaveUp = "the writer was never released by the reader";
                    }
                }
                else if (AtLanding() && Interlocked.Exchange(ref _fired, 1) == 0)
                {
                    _loadsBeforeWriter = detailLoads();
                    Writer = Task.Run(() =>
                    {
                        InWriter.Value = true;
                        return startWriter();
                    });
                    var reached = Task.WhenAny(_writerPastInvalidate.Task, Writer);
                    if (!reached.Wait(StepBound) || !_writerPastInvalidate.Task.IsCompleted)
                        GaveUp = "the writer never reached the step after its invalidate";
                }
            }
            finally
            {
                _inside = false;
            }
            return obj.GetHashCode();
        }

        private bool AtLanding()
        {
            var stored = handler.LoadedAppInfos.TryGetValue(GameId, out var game);
            return landing switch
            {
                Landing.BeforeTheLoad => !stored,
                Landing.AfterTheGameIsStored => stored && game!.Depots.Count == 1,
                _ => stored && game!.Depots.Count == 2
            };
        }
    }
}
