using System.Reflection;
using System.Runtime.InteropServices;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;

namespace SteamPrefill.Test;

// An app canceled while its depot manifests are being planned keeps none of the baselines it staged for them: a
// baseline is kept only for an app whose every chunk reached the cache, so the daemon holds nothing for it after the
// run ends.
[Collection("SteamAccountFile")]
public sealed class CanceledManifestPhaseBaselineTests
{
    private const uint AppId = 4300;
    private const string Generation = "canceled-plan";

    [DllImport("libc", EntryPoint = "mkfifo", SetLastError = true)]
    private static extern int MakeFifo([MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mode);

    // The cancel arrives while the plan reads the stored baseline of the first depot, or of the second.
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CanceledWhilePlanningDepots_KeepsNoStagedBaseline(bool cancelOnSecondDepot)
    {
        using var harness = new ManagerHarness();
        harness.ManifestReply.TrySetResult(OneChunkManifest());
        var game = harness.AddGame(AppId);
        var secondDepot = AppId + 2;
        game.Depots.Add(new DepotInfo(new KeyValue(secondDepot.ToString(System.Globalization.CultureInfo.InvariantCulture)), AppId) { ManifestId = 3 });
        harness.Session.LicenseManager._userLicenses.OwnedDepotIds.Add(secondDepot);

        // Each depot's stored baseline is a pipe, so the plan's read of it waits until the test closes the pipe.
        var root = (string)typeof(IncrementalBaselineStore).GetField("_root", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(harness.Baselines)!;
        Directory.CreateDirectory(Path.Combine(root, Generation));
        var pipes = game.Depots.Select(depot => Path.Combine(root, Generation, depot.DepotId + ".bin")).ToList();
        var reads = pipes.Select(path =>
        {
            Assert.True(MakeFifo(path, Convert.ToUInt32("600", 8)) == 0, $"mkfifo failed with {Marshal.GetLastPInvokeError()}");
            // Opening the writing end returns once the plan opens the pipe to read it.
            return Task.Run(() => new FileStream(path, FileMode.Open, FileAccess.Write));
        }).ToList();
        var allReads = reads.ToList();

        var status = await harness.StatusAsync();
        var run = harness.PrefillRequest(status, AppId);
        run.Parameters!["mode"] = "incremental";
        run.Parameters["cacheGeneration"] = Generation;
        Assert.True((await InvokeAsync(harness.Commands, run)).Success);

        // An empty baseline reads as none, so a depot whose pipe is closed is planned in full.
        var first = await Task.WhenAny(reads);
        reads.Remove(first);
        if (cancelOnSecondDepot) (await first).Dispose();
        var reading = cancelOnSecondDepot ? await reads[0] : await first;
        var cancel = await InvokeAsync(harness.Commands, new CommandRequest
        {
            Type = "cancel-prefill",
            Parameters = new() { ["operationId"] = run.Id!, ["daemonInstanceId"] = status.DaemonInstanceId! }
        });
        Assert.True(cancel.Success, cancel.Error);
        reading.Dispose();
        await harness.Owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(20));
        // A pipe the plan never reached still has its writing end waiting; reading it here lets that end open.
        for (var index = 0; index < pipes.Count; index++)
        {
            if (allReads[index].IsCompleted) continue;
            using var unblock = new FileStream(pipes[index], FileMode.Open, FileAccess.Read);
            (await allReads[index]).Dispose();
        }

        var depotHandler = (DepotHandler)typeof(SteamManager).GetField("_depotHandler", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(harness.Manager)!;
        Assert.True(depotHandler.PendingBaselineCount == 0,
            $"the canceled app still holds {depotHandler.PendingBaselineCount} staged baseline(s) after its run ended");
    }
}
