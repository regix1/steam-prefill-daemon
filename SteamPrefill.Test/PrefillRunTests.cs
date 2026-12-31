using System.Collections.Concurrent;
using SteamPrefill.Api;
using LancachePrefill.Common;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class PrefillRunTests
{
    [Fact]
    public async Task DrainRetainsRequestsRegisteredByPendingWork()
    {
        var protocol = PrefillProtocol.FromEnvironment(30);
        var options = protocol.Capture(new RunOptions { AppIds = new[] { "1" }, MaxConcurrency = 1 });
        using var budget = new RequestBudget(30);
        var claims = new ItemClaims();
        var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString(), protocol.DaemonInstanceId, options), budget, claims);
        var first = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var nested = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        run.Track(first.Task);
        run.Hold(claims.TryClaim(run.OperationId, new[] { "app:1" })!);
        var drain = run.ReleaseAsync();
        run.Track(nested.Task);
        first.SetResult();
        try
        {
            await Assert.ThrowsAsync<TimeoutException>(() => drain.WaitAsync(TimeSpan.FromMilliseconds(50)));
            Assert.Null(claims.TryClaim("other", new[] { "app:1" }));
        }
        finally
        {
            nested.SetResult();
            await drain.WaitAsync(TimeSpan.FromSeconds(5));
        }
        using var released = claims.TryClaim("other", new[] { "app:1" });
        Assert.NotNull(released);
    }

    // Canceled before the run waits for its requests, or while it does.
    [Theory(Timeout = 60_000)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACanceledRunGivesUpOnItsRequestsAndReadsTheirLateErrorAsync(bool canceledBefore)
    {
        PrefillRun run = NewRun();
        var lease = new CountedLease();
        run.Hold(lease);
        string failure = $"late-{Guid.NewGuid():N}";
        var unobserved = new ConcurrentQueue<string>();
        void Record(object? sender, UnobservedTaskExceptionEventArgs raised) => unobserved.Enqueue(raised.Exception.ToString());
        using var cancellation = new CancellationTokenSource();
        TaskScheduler.UnobservedTaskException += Record;
        try
        {
            TaskCompletionSource request = TrackRequest(run);
            if (canceledBefore)
            {
                await cancellation.CancelAsync();
            }
            Task release = run.ReleaseAsync(cancellation.Token);
            if (!canceledBefore)
            {
                await cancellation.CancelAsync();
            }
            await release.WaitAsync(TimeSpan.FromSeconds(4));
            Assert.Equal(1, lease.Released);

            request.SetException(new InvalidOperationException(failure));
            request = new TaskCompletionSource();
            await run.CompleteAsync(cancellation.Token);
            // The error of a task nobody read is raised when the task is collected.
            for (int i = 0; i < 3; i++)
            {
                await Task.Delay(50);
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Record;
        }

        Assert.DoesNotContain(unobserved, error => error.Contains(failure, StringComparison.Ordinal));
        Assert.Equal(1, lease.Released);
    }

    [Fact(Timeout = 60_000)]
    public async Task ARunThatIsNotCanceledWaitsForItsRequestsAsync()
    {
        PrefillRun run = NewRun();
        var lease = new CountedLease();
        run.Hold(lease);
        TaskCompletionSource request = TrackRequest(run);

        Task release = run.ReleaseAsync();
        // Longer than a canceled run waits.
        await Task.Delay(TimeSpan.FromSeconds(3));
        Assert.False(release.IsCompleted, "the run did not wait for its request");
        Assert.Equal(0, lease.Released);
        request.SetResult();

        await release.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, lease.Released);
    }

    private static PrefillRun NewRun()
    {
        PrefillProtocol protocol = PrefillProtocol.FromEnvironment(30);
        RunOptions options = protocol.Capture(new RunOptions { AppIds = ["1"], MaxConcurrency = 1 });
        return new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString(), protocol.DaemonInstanceId, options), new RequestBudget(30), new ItemClaims());
    }

    private static TaskCompletionSource TrackRequest(PrefillRun run)
    {
        var request = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        run.Track(request.Task);
        return request;
    }

    private sealed class CountedLease : IDisposable
    {
        private int _released;

        public int Released => Volatile.Read(ref _released);

        public void Dispose() => Interlocked.Increment(ref _released);
    }

    [Fact]
    public async Task LimitsAndInstanceRemainStableUntilRestart()
    {
        var previous = Environment.GetEnvironmentVariable("PREFILL_MAX_RUNS");
        try
        {
            Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", null);
            using var commands = new SocketCommandInterface(0);
            var first = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Type = "status" })).Data);
            Assert.Equal(4, first.MaxConcurrentRuns);
            Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", "16");
            var unchanged = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Type = "status" })).Data);
            Assert.Equal(4, unchanged.MaxConcurrentRuns);
            Assert.Equal(first.DaemonInstanceId, unchanged.DaemonInstanceId);
            using var restarted = new SocketCommandInterface(0);
            var next = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(restarted, new CommandRequest { Type = "status" })).Data);
            Assert.Equal(16, next.MaxConcurrentRuns);
            Assert.NotEqual(first.DaemonInstanceId, next.DaemonInstanceId);
        }
        finally { Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", previous); }
    }

    [Theory]
    [InlineData("0")]
    [InlineData("17")]
    [InlineData("several")]
    public void InvalidRunLimitRejectsStartup(string value)
    {
        var previous = Environment.GetEnvironmentVariable("PREFILL_MAX_RUNS");
        try
        {
            Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", value);
            Assert.Throws<ArgumentException>(() => new SocketCommandInterface(0));
        }
        finally { Environment.SetEnvironmentVariable("PREFILL_MAX_RUNS", previous); }
    }
}
