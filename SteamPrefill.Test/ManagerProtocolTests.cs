using System.Collections.Concurrent;
using System.Reflection;
using System.Text.Json;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Models;
using Xunit;
using static SteamPrefill.Test.ConcurrentPrefillTests;
using static SteamPrefill.Test.IncrementalBaselineStoreTests;

namespace SteamPrefill.Test;

// What a manager reads from the daemon to offer the prefill mode, pick a request limit, explain a game it cannot size,
// and keep the baselines of old cache generations from piling up on the config volume.
[Collection("SteamAccountFile")]
public sealed class ManagerProtocolTests
{
    [Fact(Timeout = 60_000)]
    public async Task StatusListsPrefillMode()
    {
        using var harness = new ManagerHarness();

        Assert.Contains("prefillMode", (await harness.StatusAsync()).Features);
    }

    [Fact(Timeout = 60_000)]
    public async Task WithoutARequestLimitSetEveryPathAllows128()
    {
        var previous = Environment.GetEnvironmentVariable("PREFILL_MAX_REQUESTS");
        Environment.SetEnvironmentVariable("PREFILL_MAX_REQUESTS", null);
        try
        {
            using var harness = new ManagerHarness();
            harness.AddGame(4100);
            var status = await harness.StatusAsync();
            Assert.Equal(128, status.MaxConcurrentRequests);

            var run = harness.PrefillRequest(status, 4100);
            run.Parameters!.Remove("maxConcurrency");
            Assert.True((await InvokeAsync(harness.Commands, run)).Success);
            var runs = (Dictionary<string, PrefillRun>)DaemonReliabilityTests.PrivateField(harness.Commands, "_runs").GetValue(harness.Commands)!;
            Assert.Equal(128, runs[run.Id!].Arguments.MaxConcurrentRequests);

            // A canceled sign-in still builds the manager with the arguments every estimate and cache check copies.
            using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
            using var canceled = new CancellationTokenSource();
            await canceled.CancelAsync();
            await Assert.ThrowsAsync<OperationCanceledException>(() => api.InitializeAsync(canceled.Token));
            var manager = (SteamManager)DaemonReliabilityTests.PrivateField(api, "_steamManager").GetValue(api)!;
            var arguments = (DownloadArguments)DaemonReliabilityTests.PrivateField(manager, "_downloadArgs").GetValue(manager)!;
            Assert.Equal(128, arguments.MaxConcurrentRequests);
        }
        finally { Environment.SetEnvironmentVariable("PREFILL_MAX_REQUESTS", previous); }
    }

    [Fact(Timeout = 60_000)]
    public async Task ASetRequestLimitReachesTheSignInsApi()
    {
        var previous = Environment.GetEnvironmentVariable("PREFILL_MAX_REQUESTS");
        Environment.SetEnvironmentVariable("PREFILL_MAX_REQUESTS", "40");
        try
        {
            using var commands = new SocketCommandInterface(0);
            // The sign-in waits for the one before it, which ends canceled, so no Steam connection starts.
            var earlier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            DaemonReliabilityTests.PrivateField(commands, "_loginTask").SetValue(commands, earlier.Task);
            try
            {
                var login = await InvokeAsync(commands, new CommandRequest { Id = "login-1", Type = "login" });
                Assert.True(login.Success, login.Error);
                var api = (SteamPrefillApi)DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands)!;
                Assert.Equal(40, (int)DaemonReliabilityTests.PrivateField(api, "_maxConcurrentRequests").GetValue(api)!);
            }
            finally { earlier.TrySetCanceled(); }
        }
        finally { Environment.SetEnvironmentVariable("PREFILL_MAX_REQUESTS", previous); }
    }

    [Theory(Timeout = 60_000)]
    [InlineData("login")]
    [InlineData("provide-auto-login")]
    public async Task StatusSaysWhetherASignInRuns(string command)
    {
        using var commands = new SocketCommandInterface(0);
        Assert.False(await SaysASignInRunsAsync(commands));
        // The sign-in waits for the one before it, which ends canceled, so no Steam connection starts.
        var earlier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        FieldInfo loginTask = DaemonReliabilityTests.PrivateField(commands, "_loginTask");
        loginTask.SetValue(commands, earlier.Task);
        Task<CommandResponse> answer;
        try
        {
            CommandRequest request = await SignInWhileARunDrainsTests.SignInRequestAsync(commands, command);
            // The command for a saved login answers only once that sign-in ended.
            answer = InvokeAsync(commands, request);

            Assert.True(await SaysASignInRunsAsync(commands));
        }
        finally { earlier.TrySetCanceled(); }

        await ((Task)loginTask.GetValue(commands)!).WaitAsync(TimeSpan.FromSeconds(10));
        await answer.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(await SaysASignInRunsAsync(commands));
    }

    [Fact(Timeout = 60_000)]
    public async Task UnreadableRequestLimitIsRefusedWithACode()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        var run = harness.PrefillRequest(await harness.StatusAsync(), 4100);
        run.Parameters!["maxConcurrency"] = "abc";

        var answer = await InvokeAsync(harness.Commands, run);

        Assert.False(answer.Success);
        Assert.Equal("invalid-concurrency", answer.ErrorCode);
    }

    [Theory(Timeout = 60_000)]
    [InlineData("macos")]
    [InlineData("newsystem")]
    public async Task GameWithNoDepotForTheChosenSystemAnswersUnsupportedOs(string system)
    {
        using var harness = new ManagerHarness();
        var game = harness.AddGame(4102);
        // The game's one depot ships only for a system other than Windows, and the estimate asks for Windows.
        var macOnly = new KeyValue((4102 + 1).ToString(System.Globalization.CultureInfo.InvariantCulture))
        {
            Children = { new KeyValue("config") { Children = { new KeyValue("oslist", system) } } }
        };
        game.Depots.Clear();
        game.Depots.Add(new DepotInfo(macOnly, 4102) { ManifestId = 2 });

        var status = Assert.Single(await harness.Manager.GetSelectedAppsStatusAsync(new List<uint> { 4102 }));

        Assert.True(status.IsUnsupportedOs);
        Assert.Equal("unsupported-os", status.UnavailableReasonCode);
    }

    [Fact(Timeout = 60_000)]
    public async Task RunOnANewGenerationDeletesOnlyGenerationsNoRunHolds()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        harness.AddGame(4200);
        var status = await harness.StatusAsync();
        Assert.True((await InvokeAsync(harness.Commands, GenerationRun(harness, status, 4100, "g2"))).Success);
        // The g2 run is active: it waits for its manifest.
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(10));
        foreach (var generation in new[] { "g1", "g2", "g3" }) Seed(harness, generation);

        Assert.True((await InvokeAsync(harness.Commands, GenerationRun(harness, status, 4200, "g3"))).Success);

        Assert.False(Holds(harness, "g1"));
        Assert.True(Holds(harness, "g2"));
        Assert.True(Holds(harness, "g3"));
    }

    [Fact(Timeout = 60_000)]
    public async Task RunsAdmittedBackToBackOnTwoGenerationsKeepBothFolders()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        harness.AddGame(4200);
        var status = await harness.StatusAsync();
        Seed(harness, "g1");
        Seed(harness, "g2");

        Assert.True((await InvokeAsync(harness.Commands, GenerationRun(harness, status, 4100, "g2"))).Success);
        // The newer generation's folder appears only after the bump, which waits for the g2 start's answer.
        Seed(harness, "g3");
        Assert.True((await InvokeAsync(harness.Commands, GenerationRun(harness, status, 4200, "g3"))).Success);

        Assert.False(Holds(harness, "g1"));
        Assert.True(Holds(harness, "g2"));
        Assert.True(Holds(harness, "g3"));
    }

    [Fact(Timeout = 60_000)]
    public async Task DeleteThatThrowsIsLoggedAndTheRunIsStillAdmitted()
    {
        using var harness = new ManagerHarness();
        harness.AddGame(4100);
        var logs = new ConcurrentQueue<string>();
        DaemonReliabilityTests.PrivateField(harness.Commands, "_progress")
            .SetValue(harness.Commands, new SocketCommandInterface.SocketProgress(logWriter: logs.Enqueue));
        var status = await harness.StatusAsync();
        Seed(harness, "g1");
        IncrementalBaselineStore.DeleteDirectory = (_, _) => throw new IOException("the config volume is read-only");
        try
        {
            var answer = await InvokeAsync(harness.Commands, GenerationRun(harness, status, 4100, "g2"));

            Assert.True(answer.Success, answer.Error);
        }
        finally { IncrementalBaselineStore.DeleteDirectory = Directory.Delete; }
        Assert.True(Holds(harness, "g1"));
        Assert.Contains(logs, line => line.Contains("the config volume is read-only", StringComparison.Ordinal));
    }

    private static async Task<bool> SaysASignInRunsAsync(SocketCommandInterface commands)
    {
        CommandResponse answer = await InvokeAsync(commands, new CommandRequest { Id = "status", Type = "status" });
        string json = JsonSerializer.Serialize(answer, DaemonSerializationContext.Default.CommandResponse);
        using JsonDocument status = JsonDocument.Parse(json);
        Assert.True(status.RootElement.GetProperty("data").TryGetProperty("isLoggingIn", out JsonElement value), json);
        return value.GetBoolean();
    }

    private static CommandRequest GenerationRun(ManagerHarness harness, StatusData status, uint appId, string generation)
    {
        var run = harness.PrefillRequest(status, appId);
        run.Parameters!["cacheGeneration"] = generation;
        return run;
    }

    // Depot 1 is no game's depot, so only the generation's folder decides whether its baseline is still there.
    private static void Seed(ManagerHarness harness, string generation) =>
        harness.Baselines.Commit(new[] { CreateManifest(1, 1, ("chunk", 10)) }, generation);

    private static bool Holds(ManagerHarness harness, string generation) => harness.Baselines.Get(1, generation) != null;
}
