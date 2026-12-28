using System.Diagnostics;
using Spectre.Console.Testing;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StopDuringStatusAndClearTests
{
    [Fact(Timeout = 30_000)]
    public async Task StatusDuringStop_RefusesInsteadOfReportingSignedOutAsync()
    {
        using var session = new Steam3Session(new TestConsole());
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using SteamPrefillApi api = DaemonReliabilityTests.CreateApiOverSession(session);
        DaemonReliabilityTests.PrivateField(api, "_isInitialized").SetValue(api, true);
        using var commands = new SocketCommandInterface(0);
        DaemonReliabilityTests.PrivateField(commands, "_api").SetValue(commands, api);
        var heldLogin = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        DaemonReliabilityTests.PrivateField(commands, "_loginTask").SetValue(commands, heldLogin.Task);
        var stopCts = (CancellationTokenSource)DaemonReliabilityTests.PrivateField(commands, "_cts").GetValue(commands)!;
        Task stopTask = Task.CompletedTask;

        try
        {
            await commands.StartAsync();
            stopTask = Task.Run(commands.StopAsync);
            await ConcurrentPrefillTests.WaitUntilAsync(() =>
                stopCts.IsCancellationRequested
                && DaemonReliabilityTests.PrivateField(commands, "_api").GetValue(commands) is null);

            CommandResponse reply = await ConcurrentPrefillTests.InvokeAsync(
                commands,
                new CommandRequest { Id = "status-during-stop", Type = "status" });
            StatusData? statusReply = reply.Data as StatusData;

            Assert.False(
                reply.Success,
                $"Status answered during stop succeeded instead of refusing (isLoggedIn={statusReply?.IsLoggedIn}, errorCode={statusReply?.ErrorCode ?? "<null>"}).");
        }
        finally
        {
            heldLogin.TrySetResult();
            await stopTask.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }

    [Fact(Timeout = 30_000)]
    public async Task StopAndDispose_WhileClearCacheDeletesFolder_ReturnBeforeDockerKillAsync()
    {
        var harness = new ConcurrentPrefillTests.ManagerHarness();
        string marker = ConcurrentPrefillTests.ManagerHarness.WriteTempFile();
        var deleteEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var releaseDelete = new ManualResetEventSlim();
        Task<CommandResponse> clearTask = Task.FromResult(new CommandResponse());
        Task stopAndDispose = Task.CompletedTask;

        try
        {
            await harness.Commands.StartAsync();
            SteamPrefillApi.DeleteDirectory = (_, _) =>
            {
                deleteEntered.TrySetResult();
                releaseDelete.Wait();
            };

            clearTask = Task.Run(harness.ClearCacheAsync);
            await deleteEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Stopwatch elapsed = Stopwatch.StartNew();
            stopAndDispose = Task.Run(async () =>
            {
                await harness.Commands.StopAsync();
                harness.Commands.Dispose();
            });
            Task finished = await Task.WhenAny(stopAndDispose, Task.Delay(TimeSpan.FromSeconds(8)));
            elapsed.Stop();

            Assert.True(
                ReferenceEquals(finished, stopAndDispose),
                $"StopAsync and Dispose were still blocked after {elapsed.Elapsed.TotalSeconds:F2}s while clear-cache held the lifecycle lock.");
            await stopAndDispose;
        }
        finally
        {
            releaseDelete.Set();
            await Task.WhenAll(clearTask, stopAndDispose).WaitAsync(TimeSpan.FromSeconds(10));
            SteamPrefillApi.DeleteDirectory = Directory.Delete;
            if (File.Exists(marker))
            {
                File.Delete(marker);
            }
            harness.Dispose();
        }
    }
}
