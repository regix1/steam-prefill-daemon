using System.Collections.Concurrent;
using System.Net;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;
using static SteamPrefill.Test.DaemonReliabilityTests;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class CanceledManifestReadBesideFailedRefillTests
{
    // Only turns a step that never comes into a failed test instead of a hung one.
    private static readonly TimeSpan StepBound = TimeSpan.FromSeconds(30);

    public enum Order
    {
        RefillFailsThenCancelThenDropResumes,
        CancelThenDropResumesThenRefillFails,
        RefillFailsThenDropResumesThenCancel
    }

    // A manifest read's only edge answers 503, so the read drops it and waits for the pool's refill from Steam, which
    // fails as Steam not giving game details.  The person cancels the read.  Whichever comes first, the refill's
    // failure, the cancel or the drop going on, a read canceled before it ends ends canceled, never as the refill's
    // Steam failure.  The read runs on a context the test pumps by hand, so the drop's resume waits for the test.
    [Theory]
    [InlineData(Order.RefillFailsThenCancelThenDropResumes)]
    [InlineData(Order.CancelThenDropResumesThenRefillFails)]
    [InlineData(Order.RefillFailsThenDropResumesThenCancel)]
    public void CanceledManifestRead_EndsCanceledWhateverTheRefillFailedWith(Order order)
    {
        var console = new TestConsole();
        var refillAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var refillAnswer = new TaskCompletionSource<Server[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pool = new CdnPool(console, () =>
        {
            refillAsked.TrySetResult();
            return refillAnswer.Task;
        });
        pool.AvailableServerEndpoints.Push(CreateCdnServer("edge-0"));
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL),
            (_, _, _) => Task.FromException<DepotManifest>(
                new HttpRequestException("503 Service Unavailable", null, HttpStatusCode.ServiceUnavailable)));
        var depot = CreateUncachedDepot();
        using var cancellation = new CancellationTokenSource();
        using var resumes = new HandPumpedContext();
        var previous = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(resumes);
        try
        {
            var read = handler.GetAllManifestsAsync(new List<DepotInfo> { depot }, cancellation.Token);
            // The refill starts only when the read drops its edge, and the drop then waits on it.
            resumes.RunUntil(refillAsked.Task, StepBound);

            switch (order)
            {
                case Order.RefillFailsThenCancelThenDropResumes:
                    FailRefill(refillAnswer);
                    resumes.WaitForResume(StepBound);
                    cancellation.Cancel();
                    break;
                case Order.CancelThenDropResumesThenRefillFails:
                    // The cancel runs on the test thread, so the drop resumes inside it or is left posted.
                    cancellation.Cancel();
                    resumes.RunWaiting();
                    FailRefill(refillAnswer);
                    break;
                default:
                    FailRefill(refillAnswer);
                    resumes.WaitForResume(StepBound);
                    resumes.RunNext();
                    cancellation.Cancel();
                    break;
            }
            resumes.RunUntil(read, StepBound);

            var failure = read.Exception?.GetBaseException();
            Assert.True(read.IsCanceled || failure is OperationCanceledException,
                $"{order}: a manifest read canceled before it ended did not end canceled: "
                + (failure == null ? $"it ended {read.Status}" : $"{failure.GetType().Name}: {failure.Message}"));
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
            refillAnswer.TrySetCanceled();
            File.Delete(depot.ManifestFileName);
        }
    }

    private static void FailRefill(TaskCompletionSource<Server[]> refillAnswer)
        => refillAnswer.TrySetException(new SteamConnectionException(SteamFailure.GameDetailsUnavailable));

    /// <summary>
    /// Holds every continuation posted to it until the test runs it on the test thread, so a step that would resume at
    /// once waits while the test does the next step of the order.
    /// </summary>
    private sealed class HandPumpedContext : SynchronizationContext, IDisposable
    {
        private readonly ConcurrentQueue<(SendOrPostCallback Callback, object? State)> _posted = new();
        private readonly SemaphoreSlim _waiting = new(0);

        public override void Post(SendOrPostCallback d, object? state)
        {
            _posted.Enqueue((d, state));
            _waiting.Release();
        }

        public override void Send(SendOrPostCallback d, object? state)
            => throw new NotSupportedException("The read under test only posts.");

        public override SynchronizationContext CreateCopy() => this;

        /// <summary>Waits until a continuation is posted, without running it.</summary>
        internal void WaitForResume(TimeSpan bound)
        {
            Assert.True(_waiting.Wait(bound), "nothing resumed within the bound");
            _waiting.Release();
        }

        internal void RunNext()
        {
            Assert.True(_waiting.Wait(0), "no continuation was waiting to run");
            Assert.True(_posted.TryDequeue(out var next), "no continuation was waiting to run");
            next.Callback(next.State);
        }

        /// <summary>Runs the continuations already posted, without waiting for more.</summary>
        internal void RunWaiting()
        {
            while (_waiting.Wait(0))
            {
                Assert.True(_posted.TryDequeue(out var next), "a posted continuation was lost");
                next.Callback(next.State);
            }
        }

        internal void RunUntil(Task task, TimeSpan bound)
        {
            var until = DateTime.UtcNow + bound;
            while (!task.IsCompleted)
            {
                Assert.True(DateTime.UtcNow < until, "the read did not reach its next step within the bound");
                if (_waiting.Wait(TimeSpan.FromMilliseconds(50)))
                {
                    Assert.True(_posted.TryDequeue(out var next), "a posted continuation was lost");
                    next.Callback(next.State);
                }
            }
        }

        public void Dispose() => _waiting.Dispose();
    }
}
