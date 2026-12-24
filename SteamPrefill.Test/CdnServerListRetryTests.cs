using System.Collections;
using System.Reflection;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.Internal;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class CdnServerListRetryTests
{
    [Theory(Timeout = 60_000)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnansweredOrFailedServerListRequest_RetriesAndLoadsServers(bool remoteFailure)
    {
        var console = new TestConsole();
        using var session = new Steam3Session(console);
        DaemonReliabilityTests.PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        AppSteamLeavesOutTests.SetConnected(client);
        object jobManager = typeof(SteamClient).GetField("jobManager", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        IDictionary activeJobs = (IDictionary)jobManager.GetType().GetField("asyncJobs", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(jobManager)!;

        var pool = new CdnPool(console, session);
        using var stop = new CancellationTokenSource();
        int attempts = 0;

        Task responder = Task.Run(async () =>
        {
            var handled = new HashSet<JobID>();
            while (!stop.Token.IsCancellationRequested)
            {
                AsyncJob[] jobs = activeJobs.Values.Cast<AsyncJob>().Where(job => !handled.Contains(job.JobID)).ToArray();
                foreach (AsyncJob job in jobs)
                {
                    handled.Add(job.JobID);
                    int attempt = Interlocked.Increment(ref attempts);
                    if (attempt == 1)
                    {
                        MethodInfo setFailed = typeof(AsyncJob).GetMethod("SetFailed", BindingFlags.Instance | BindingFlags.NonPublic)!;
                        setFailed.Invoke(job, new object[] { remoteFailure });
                    }
                    else
                    {
                        AppSteamLeavesOutTests.PostCallback(client, job.JobID, CreateServersResponse(5));
                        return;
                    }
                }
                await Task.Delay(10, stop.Token);
            }
        }, stop.Token);

        Exception? failure = null;
        try
        {
            failure = await Record.ExceptionAsync(() => pool.PopulateAvailableServersAsync().WaitAsync(TimeSpan.FromSeconds(20)));
        }
        finally
        {
            stop.Cancel();
            await Record.ExceptionAsync(() => responder);
        }

        Assert.True(
            failure == null && pool.AvailableServerEndpoints.Count == 5,
            $"remoteFailure={remoteFailure}, attempts={attempts}: expected retry to populate 5 servers, got failure={failure?.GetType().Name}: {failure?.Message}, servers={pool.AvailableServerEndpoints.Count}");
    }

    private static SteamUnifiedMessages.ServiceMethodResponse<CContentServerDirectory_GetServersForSteamPipe_Response> CreateServersResponse(int count)
    {
        var body = new CContentServerDirectory_GetServersForSteamPipe_Response();
        for (int index = 0; index < count; index++)
        {
            body.servers.Add(new CContentServerDirectory_ServerInfo
            {
                type = "SteamCache",
                host = $"edge-{index}.steamcontent.com",
                vhost = $"edge-{index}.steamcontent.com",
                https_support = "optional",
                load = index + 1
            });
        }
        return PrefillCatalogAndMissingAppTests.CreateServiceMethodResponse(body);
    }
}
