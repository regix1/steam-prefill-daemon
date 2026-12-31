using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LancachePrefill.Common;
using Moq;
using Spectre.Console;
using Spectre.Console.Testing;
using SteamKit2;
using SteamKit2.CDN;
using SteamPrefill.Api;
using SteamPrefill.Handlers;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Models;
using SteamPrefill.Models.Exceptions;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class DaemonReliabilityTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task PicsFailure_UsesLiveAuthenticationAndPreservesCause(bool productStage, bool lost)
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, !lost);
        var cause = new AsyncJobFailedException();
        SteamApps.PICSTokensCallback tokens = AppSteamLeavesOutTests.CreateEmptyTokensCallback();
        var handler = new AppInfoHandler(new TestConsole(), session, session.LicenseManager,
            _ => productStage ? Task.FromResult(tokens) : Task.FromException<SteamApps.PICSTokensCallback>(cause),
            _ => Task.FromException<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(cause));

        var error = await Assert.ThrowsAsync<SteamConnectionException>(() => handler.GetAppInfoAsync(222));
        Assert.Same(cause, error.InnerException);
        Assert.Equal(lost ? SteamFailure.AuthLost : SteamFailure.GameDetailsUnavailable, error.Failure);
        Assert.Empty(handler.LoadedAppInfos);
        Assert.DoesNotContain(nameof(AsyncJobFailedException), error.Message, StringComparison.Ordinal);
        using var context = JsonDocument.Parse(error.GetContext("get-owned-games", "request-1"));
        Assert.Equal(productStage ? "product-details" : "access-tokens", context.RootElement.GetProperty("picsStage").GetString());
        Assert.Equal("request-1", context.RootElement.GetProperty("operationId").GetString());
        Assert.Equal(222u, context.RootElement.GetProperty("appIds")[0].GetUInt32());
        Assert.Equal(!lost, session.IsAuthenticated);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdleSteamLoss_IsConsumedByPumpAndInvalidatesApi(bool disconnect)
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var lost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var losses = 0;
        session.AuthenticationLost += _ => { Interlocked.Increment(ref losses); lost.TrySetResult(); };
        var client = (SteamClient)typeof(Steam3Session).GetField("_steamClient", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        CallbackMsg callback = disconnect
            ? (SteamClient.DisconnectedCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamClient.DisconnectedCallback))
            : (SteamUser.LoggedOffCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOffCallback));
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(callback, new JobID(0));
        client.PostCallback(callback);
        await lost.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(session.IsAuthenticated);
        client.PostCallback(callback);
        session.Disconnect();
        Assert.Equal(1, losses);
        var pump = (Task)typeof(Steam3Session).GetField("_pump", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        Assert.True(pump.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task SessionLoss_UnblocksLicenseWait()
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var waiting = session.WaitForLicenseCallback();
        session.Disconnect();
        var error = await Assert.ThrowsAsync<SteamConnectionException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(SteamFailure.AuthLost, error.Failure);
    }

    [Fact]
    public async Task LoggedOffBeforeInitializationContinuation_CannotRestoreReadiness()
    {
        using var session = new Steam3Session(new TestConsole());
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        typeof(SteamPrefillApi).GetField("_steamManager", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api,
            new SteamManager(new TestConsole(), new DownloadArguments(), session));
        var client = (SteamClient)typeof(Steam3Session).GetField("_steamClient", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        var loggedOn = (SteamUser.LoggedOnCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOnCallback));
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(loggedOn, new JobID(0));
        typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.Result))!.SetValue(loggedOn, EResult.OK);
        var loggedOff = (SteamUser.LoggedOffCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOffCallback));
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(loggedOff, new JobID(0));
        var lost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        session.AuthenticationLost += _ => lost.TrySetResult();
        client.PostCallback(loggedOn);
        client.PostCallback(loggedOff);
        await lost.Task.WaitAsync(TimeSpan.FromSeconds(2));
        typeof(SteamPrefillApi).GetField("_isInitialized", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, true);
        Assert.False(api.IsInitialized);
        Assert.False(session.IsAuthenticated);
    }

    [Fact]
    public async Task CallbackShutdown_DoesNotWaitOnItsOwnPump()
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        session.AuthenticationLost += _ => { session.Disconnect(); stopped.TrySetResult(); };
        var callback = (SteamUser.LoggedOffCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOffCallback));
        typeof(CallbackMsg).GetProperty(nameof(CallbackMsg.JobID))!.SetValue(callback, new JobID(0));
        var client = (SteamClient)typeof(Steam3Session).GetField("_steamClient", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        client.PostCallback(callback);
        await stopped.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(session.IsAuthenticated);
    }

    [Fact]
    public void WireFields_AreOptionalAndNeverExposeException()
    {
        var result = new PrefillResult
        {
            Success = false,
            ErrorCode = "auth-lost",
            RequiresLogin = true,
            Exception = new SteamConnectionException(SteamFailure.AuthLost, new AsyncJobFailedException())
        };
        var json = JsonSerializer.Serialize(result, DaemonSerializationContext.Default.PrefillResult);
        Assert.DoesNotContain("exception", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SteamKit", json, StringComparison.Ordinal);
        var old = JsonSerializer.Deserialize("{\"success\":true}", DaemonSerializationContext.Default.PrefillResult)!;
        Assert.Null(old.ErrorCode);
        Assert.Null(old.RequiresLogin);
        var progress = JsonSerializer.Deserialize("{\"state\":\"completed\"}", DaemonSerializationContext.Default.PrefillProgressUpdate)!;
        Assert.Null(progress.OperationId);
        Assert.Null(progress.ErrorCode);
        Assert.Null(progress.RequiresLogin);
    }

    [Fact]
    public async Task UnknownCommand_ReturnsCorrelatedSafeFailure()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        var method = typeof(SocketCommandInterface).GetMethod("HandleCommandAsync", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var response = await (Task<CommandResponse>)method.Invoke(commands, new object[]
            { new CommandRequest { Id = "unknown-1", Type = "not-a-command" }, CancellationToken.None })!;
        Assert.False(response.Success);
        Assert.Equal("unknown-1", response.Id);
        Assert.DoesNotContain("not-a-command", response.Error!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CacheStatusAppIdsFeatureValidatesCurrentAndLegacyRequests()
    {
        var clock = new CacheStatusClock(new DateTimeOffset(2026, 9, 21, 0, 0, 0, TimeSpan.Zero));
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(session, true);
        var apps = new Mock<AppInfoHandler>(new TestConsole(), session, session.LicenseManager);
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"), clock: clock);
        typeof(SteamPrefillApi).GetField("_steamManager", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(api, new SteamManager(
                new TestConsole(),
                new DownloadArguments(),
                session,
                appInfoHandler: apps.Object,
                clock: clock));
        typeof(SteamPrefillApi).GetField("_isInitialized", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(api, true);
        using var commands = new SocketCommandInterface(GetFreeTcpPort(), clock);
        typeof(SocketCommandInterface).GetField("_api", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(commands, api);

        var status = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Contains("cacheStatusAppIds", status.Features);
        Assert.Contains("cacheStatusV2", status.Features);

        var versionTwo = await InvokeAsync(commands, new CommandRequest
        {
            Id = "v2-empty",
            Type = "check-cache-status",
            Parameters = new()
            {
                ["cacheStatusVersion"] = "2",
                ["appIds"] = "[]",
                ["cachedDepots"] = "[]",
                ["scope"] = "[]",
                ["expiresAtUtc"] = clock.GetUtcNow().AddMinutes(1).ToString("O")
            }
        });
        Assert.True(versionTwo.Success);
        var versionTwoResult = Assert.IsType<CacheStatusResult>(versionTwo.Data);
        Assert.Equal(2, versionTwoResult.Version);
        Assert.Empty(versionTwoResult.Apps);
        Assert.Null(versionTwoResult.Message);

        var serialized = JsonSerializer.Serialize(new CacheStatusResult
        {
            Version = 2,
            Apps = new List<AppCacheStatus>
            {
                new()
                {
                    AppId = 1,
                    Outcome = CacheOutcome.Unknown,
                    Reason = CacheReason.NoCacheEvidence
                }
            }
        }, DaemonSerializationContext.Default.CacheStatusResult);
        using var document = JsonDocument.Parse(serialized);
        var serializedStatus = document.RootElement.GetProperty("apps")[0];
        Assert.Equal("Unknown", serializedStatus.GetProperty("outcome").GetString());
        Assert.Equal("NoCacheEvidence", serializedStatus.GetProperty("reason").GetString());

        var expired = await InvokeAsync(commands, new CommandRequest
        {
            Id = "v2-expired",
            Type = "check-cache-status",
            Parameters = new()
            {
                ["cacheStatusVersion"] = "2",
                ["appIds"] = "[1]",
                ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":1,\"authority\":\"Empty\"}]",
                ["expiresAtUtc"] = clock.GetUtcNow().AddSeconds(-1).ToString("O")
            }
        });
        Assert.True(expired.Success);
        var expiredResult = Assert.IsType<CacheStatusResult>(expired.Data);
        Assert.Null(expiredResult.Message);
        var expiredStatus = Assert.Single(expiredResult.Apps);
        Assert.Equal(CacheOutcome.Unknown, expiredStatus.Outcome);
        Assert.Equal(CacheReason.DeadlineReached, expiredStatus.Reason);
        apps.Verify(handler => handler.RetrieveAppMetadataAsync(
            It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()), Times.Never);

        var current = await InvokeAsync(commands, new CommandRequest
        {
            Id = "current-empty",
            Type = "check-cache-status",
            Parameters = new() { ["appIds"] = "[]", ["cachedDepots"] = "[]" }
        });
        Assert.True(current.Success);
        Assert.Empty(Assert.IsType<CacheStatusResult>(current.Data).Apps);

        var legacy = await InvokeAsync(commands, new CommandRequest
        {
            Id = "legacy-empty",
            Type = "check-cache-status",
            Parameters = new() { ["cachedDepots"] = "[]" }
        });
        Assert.True(legacy.Success);
        Assert.Empty(Assert.IsType<CacheStatusResult>(legacy.Data).Apps);

        foreach (var invalid in new[]
        {
            new Dictionary<string, string> { ["appIds"] = "null", ["cachedDepots"] = "[]" },
            new Dictionary<string, string> { ["appIds"] = "{}", ["cachedDepots"] = "[]" },
            new Dictionary<string, string> { ["appIds"] = "[]" },
            new Dictionary<string, string> { ["appIds"] = "[]", ["cachedDepots"] = "null" },
            new Dictionary<string, string> { ["appIds"] = "[]", ["cachedDepots"] = "{}" }
        })
        {
            var response = await InvokeAsync(commands, new CommandRequest
            {
                Id = Guid.NewGuid().ToString("N"),
                Type = "check-cache-status",
                Parameters = invalid
            });
            Assert.False(response.Success);
            Assert.Null(response.Data);
        }

        var future = clock.GetUtcNow().AddMinutes(1).ToString("O");
        foreach (var invalid in new[]
        {
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "1", ["appIds"] = "[]", ["cachedDepots"] = "[]",
                ["scope"] = "[]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[1,1]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":1,\"authority\":\"Empty\"}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[1]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":1}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[1]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":1,\"authority\":1}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[1]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":1,\"authority\":\"empty\"}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[1]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":2,\"authority\":\"Empty\"}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[0]", ["cachedDepots"] = "[]",
                ["scope"] = "[{\"appId\":0,\"authority\":\"Empty\"}]", ["expiresAtUtc"] = future
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[]", ["cachedDepots"] = "[]",
                ["scope"] = "[]", ["expiresAtUtc"] = "not-a-date"
            },
            new Dictionary<string, string>
            {
                ["cacheStatusVersion"] = "2", ["appIds"] = "[]", ["cachedDepots"] = "[]",
                ["scope"] = "{}", ["expiresAtUtc"] = future
            }
        })
        {
            var response = await InvokeAsync(commands, new CommandRequest
            {
                Id = Guid.NewGuid().ToString("N"),
                Type = "check-cache-status",
                Parameters = invalid
            });
            Assert.False(response.Success);
            Assert.Null(response.Data);
        }
    }

    [Theory]
    [InlineData("get-owned-games", false)]
    [InlineData("get-owned-games", true)]
    [InlineData("get-selected-apps-status", false)]
    [InlineData("get-selected-apps-status", true)]
    [InlineData("check-cache-status", false)]
    [InlineData("check-cache-status", true)]
    public async Task QueryFailure_ReturnsSafeFailureWithoutPrefillTerminal(string command, bool productStage)
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        var cause = new AsyncJobFailedException();
        SteamApps.PICSTokensCallback tokens = AppSteamLeavesOutTests.CreateEmptyTokensCallback();
        var handler = new AppInfoHandler(new TestConsole(), session, session.LicenseManager,
            _ => productStage ? Task.FromResult(tokens) : Task.FromException<SteamApps.PICSTokensCallback>(cause),
            _ => Task.FromException<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(cause));
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        var manager = new SteamManager(new TestConsole(), new DownloadArguments(), session, appInfoHandler: handler);
        typeof(SteamPrefillApi).GetField("_steamManager", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, manager);
        typeof(SteamPrefillApi).GetField("_isInitialized", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, true);
        typeof(SteamPrefillApi).GetField("_selectedAppsCache", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(api, new List<uint> { 222 });
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        typeof(SocketCommandInterface).GetField("_api", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(commands, api);
        var instance = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "status-1", Type = "status" })).Data).DaemonInstanceId!;
        var runId = Guid.NewGuid().ToString("D");
        var published = new ConcurrentQueue<RunSnapshot>();
        var options = new RunOptions { AppIds = ["222"], MaxConcurrency = 1 };
        var progress = new RunProgress(runId, instance, options, (snapshot, _) => { published.Enqueue(snapshot); return Task.CompletedTask; });
        var run = new PrefillRun(options, progress, (RequestBudget)PrivateField(commands, "_budget").GetValue(commands)!, (ItemClaims)PrivateField(commands, "_claims").GetValue(commands)!);
        var owner = (OwnedOperationCoordinator)PrivateField(commands, "_prefillOperation").GetValue(commands)!;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Assert.True((await owner.StartAsync(runId, "fingerprint", progress, token => release.Task.WaitAsync(token))).Accepted);
        ((Dictionary<string, PrefillRun>)PrivateField(commands, "_runs").GetValue(commands)!).Add(runId, run);
        var runBefore = progress.Snapshot;
        try
        {
            var method = typeof(SocketCommandInterface).GetMethod("HandleCommandAsync", BindingFlags.NonPublic | BindingFlags.Instance)!;
            var response = await (Task<CommandResponse>)method.Invoke(commands, new object[]
            {
                new CommandRequest { Id = "query-1", Type = command, Parameters = new Dictionary<string, string>
                    { ["cachedDepots"] = "[{\"appId\":222,\"depotId\":223,\"manifestId\":\"1\"}]" } },
                CancellationToken.None
            })!;
            Assert.False(response.Success);
            Assert.Null(response.Data);
            Assert.Equal("query-1", response.Id);
            Assert.Equal("game-details-unavailable", response.ErrorCode);
            Assert.False(response.RequiresLogin);
            Assert.Equal("Steam did not return game details. Try again.", response.Error);
            Assert.Null(progress.Terminal);
            Assert.Equal(runBefore, progress.Snapshot);
            Assert.Empty(published);
            Assert.True(owner.IsRunning);
        }
        finally
        {
            release.TrySetResult();
            await owner.WaitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PendingPicsRequest_StopsOnLossOrUserCancellation(bool cancel)
    {
        using var session = new Steam3Session(new TestConsole());
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session, true);
        var response = new TaskCompletionSource<SteamApps.PICSTokensCallback>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new AppInfoHandler(new TestConsole(), session, session.LicenseManager,
            _ => { started.TrySetResult(); return response.Task; });
        using var cancellation = new CancellationTokenSource();
        var query = handler.GetAppInfoAsync(222, cancellation.Token);
        await started.Task;
        if (cancel) cancellation.Cancel();
        else session.Disconnect();
        if (cancel) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => query.WaitAsync(TimeSpan.FromSeconds(2)));
        else Assert.Equal(SteamFailure.AuthLost, (await Assert.ThrowsAsync<SteamConnectionException>(() => query.WaitAsync(TimeSpan.FromSeconds(2)))).Failure);
        response.TrySetResult(null!);
        Assert.Empty(handler.LoadedAppInfos);
    }

    [Fact]
    public async Task ControlCommand_RespondsWhileSerializedCommandIsRunning()
    {
        var longCommandStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseLongCommand = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var port = GetFreeTcpPort();

        await using var server = new SocketServer(port, bindAddress: IPAddress.Loopback)
        {
            CommandLaneSelector = request => request.Type == "status"
                ? DaemonCommandLane.Control
                : DaemonCommandLane.Serialized,
            OnCommand = async (request, cancellationToken) =>
            {
                if (request.Type == "prefill")
                {
                    longCommandStarted.TrySetResult();
                    await releaseLongCommand.Task.WaitAsync(cancellationToken);
                }

                return new CommandResponse
                {
                    Id = request.Id,
                    Success = true,
                    Message = request.Type
                };
            }
        };

        await server.StartAsync();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var stream = client.GetStream();
        await AuthenticateIfRequiredAsync(stream);

        await WriteRequestAsync(stream, new CommandRequest { Id = "long-1", Type = "prefill" });
        await longCommandStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WriteRequestAsync(stream, new CommandRequest { Id = "control-1", Type = "status" });

        var controlResponse = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("control-1", controlResponse.Id);
        Assert.Equal("status", controlResponse.Message);

        releaseLongCommand.TrySetResult();
        var longResponse = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("long-1", longResponse.Id);
    }

    [Fact]
    public async Task ClientDisconnect_CancelsItsRunningCommand()
    {
        var commandStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var commandCanceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var port = GetFreeTcpPort();

        await using var server = new SocketServer(port, bindAddress: IPAddress.Loopback)
        {
            CommandLaneSelector = _ => DaemonCommandLane.Concurrent,
            OnCommand = async (request, cancellationToken) =>
            {
                commandStarted.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                }
                finally
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        commandCanceled.TrySetResult();
                    }
                }

                return new CommandResponse { Id = request.Id, Success = true };
            }
        };

        await server.StartAsync();
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, port);
            var stream = client.GetStream();
            await AuthenticateIfRequiredAsync(stream);
            await WriteRequestAsync(stream, new CommandRequest { Id = "disconnect-1", Type = "prefill" });
            await commandStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        }

        await commandCanceled.Task.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void SocketLogging_SuppressesDebugByDefault_AndPreservesWarnings()
    {
        var defaultLogs = new List<string>();
        var defaultProgress = new SocketCommandInterface.SocketProgress(logWriter: defaultLogs.Add);

        defaultProgress.OnLog(LogLevel.Debug, "hidden-debug");
        defaultProgress.OnLog(LogLevel.Warning, "visible-warning");

        Assert.DoesNotContain(defaultLogs, line => line.Contains("hidden-debug", StringComparison.Ordinal));
        Assert.Contains(defaultLogs, line => line.Contains("visible-warning", StringComparison.Ordinal));

        var debugLogs = new List<string>();
        var debugProgress = new SocketCommandInterface.SocketProgress(enableDebugLogs: true, logWriter: debugLogs.Add);
        debugProgress.OnLog(LogLevel.Debug, "visible-debug");

        Assert.Contains(debugLogs, line => line.Contains("visible-debug", StringComparison.Ordinal));
    }

    [Fact]
    public void DaemonStartupMessages_AreConcise()
    {
        var messages = new[]
        {
            DaemonMode.GetUnixStartupMessage("/tmp/daemon.sock"),
            DaemonMode.GetTcpStartupMessage(12345)
        };

        Assert.All(messages, message =>
        {
            Assert.DoesNotContain("┌", message, StringComparison.Ordinal);
            Assert.DoesNotContain("SECURITY", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("[DEBUG]", message, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void SteamKitListenerConstruction_DoesNotEnableGlobalDebugTracing()
    {
        var wasEnabled = DebugLog.Enabled;
        try
        {
            DebugLog.Enabled = false;
            _ = new SteamKitDebugListener(new TestConsole());
            Assert.False(DebugLog.Enabled);
        }
        finally
        {
            DebugLog.Enabled = wasEnabled;
        }
    }

    [Fact]
    public async Task SteamChartsRequest_PropagatesCallerCancellation()
    {
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var httpClient = new HttpClient(new BlockingHttpHandler(requestStarted));
        using var cancellation = new CancellationTokenSource();

        var requestTask = SteamChartsService.MostPlayedByDailyPlayersAsync(
            new TestConsole(),
            httpClient,
            cancellation.Token);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => requestTask);
    }

    [Fact]
    public async Task CdnServerRequest_PropagatesCallerCancellation()
    {
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<Server[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pool = new CdnPool(
            new TestConsole(),
            () =>
            {
                requestStarted.TrySetResult();
                return response.Task;
            });
        using var cancellation = new CancellationTokenSource();

        var requestTask = pool.PopulateAvailableServersAsync(cancellation.Token);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => requestTask);
        response.TrySetCanceled();
    }

    [Fact(Timeout = 30_000)]
    public async Task CdnServerRequestSteamNeverAnswers_IsRetriedAndEndsAsExhausted()
    {
        int requests = 0;
        var pool = new CdnPool(new TestConsole(), () =>
        {
            Interlocked.Increment(ref requests);
            return Task.FromCanceled<Server[]>(new CancellationToken(canceled: true));
        });

        Exception? failure = await Record.ExceptionAsync(() => pool.PopulateAvailableServersAsync());

        Assert.True(failure is CdnExhaustionException && requests == 4,
            $"four unanswered requests should end as an empty pool, got {requests} requests and {failure?.GetType().Name}: {failure?.Message}");
    }

    [Fact(Timeout = 30_000)]
    public async Task CdnServerRequestAfterALostSignIn_EndsAsAuthLost()
    {
        using var session = new Steam3Session(new TestConsole());
        var pool = new CdnPool(new TestConsole(), session);
        session.Disconnect();

        Exception? failure = await Record.ExceptionAsync(() => pool.PopulateAvailableServersAsync());

        Assert.True(failure is SteamConnectionException { Failure: SteamFailure.AuthLost },
            $"a lost sign-in ended the server request with {failure?.GetType().Name}: {failure?.Message}");
    }

    [Fact]
    public async Task ManifestRequestCode_PropagatesCallerCancellation()
    {
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ =>
            {
                requestStarted.TrySetResult();
                return response.Task;
            },
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start before the request code completes."));
        using var cancellation = new CancellationTokenSource();

        var requestTask = handler.GetAllManifestsAsync(
            new List<DepotInfo> { CreateUncachedDepot() },
            cancellation.Token);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => requestTask);
        response.TrySetCanceled();
    }

    // A prefill's first Steam call is app metadata. When the connection is gone the PICS job never
    // completes, so the run used to sit silent with no download and no error until the caller's stall
    // timeout. The wait is bounded now, and the run fails with a reason naming Steam.
    [Fact(Timeout = 120_000)]
    public async Task AppMetadataRequest_TimesOutWhenSteamNeverAnswers()
    {
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<SteamApps.PICSTokensCallback>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        var appInfoHandler = new AppInfoHandler(
            new TestConsole(),
            steam3,
            steam3.LicenseManager,
            _ =>
            {
                requestStarted.TrySetResult();
                return response.Task;
            });

        var requestTask = appInfoHandler.GetAppInfoAsync(222, CancellationToken.None);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        var exception = await Assert.ThrowsAsync<SteamConnectionException>(() => requestTask);
        Assert.Equal(SteamFailure.GameDetailsUnavailable, exception.Failure);
        Assert.IsType<TimeoutException>(exception.InnerException);
        response.TrySetCanceled();
    }

    // The pool is a stack, so a server returned after a failure is the very next one taken, and Steam keeps
    // listing a server after it has been dropped, so a refill would hand it straight back. One dead CDN edge
    // therefore answered every retry, and every download, until the process restarted. A server that fails with
    // a server-side error is now dropped instead of returned, left out of the refill, and the retry reaches a
    // different one.
    [Theory]
    [InlineData(HttpStatusCode.GatewayTimeout)]
    public async Task ManifestDownloadOnFailingCdn_RetriesOnADifferentServer(HttpStatusCode status)
    {
        var console = new TestConsole();
        var serversUsed = new List<Server>();
        var steamHosts = Enumerable.Range(0, 8).Select(i => $"cdn-{i}").ToList();
        var pool = new CdnPool(console, () => Task.FromResult(steamHosts.Select(CreateCdnServer).ToArray()));
        // Holding only the minimum, so the first drop makes the pool ask Steam again, and Steam still lists the
        // server that just failed.
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(steamHosts.Take(5).Select(CreateCdnServer));
        var handler = new ManifestHandler(
            console,
            pool,
            _ => Task.FromResult(1UL),
            (_, _, server) =>
            {
                serversUsed.Add(server);
                // A faulted task, not a synchronous throw: the real client is an async method, and the
                // connection handling being tested only runs once the download task is awaited.
                return Task.FromException<DepotManifest>(new SteamKitWebRequestException(
                    $"{(int)status} {status}",
                    new HttpResponseMessage(status)));
            });
        var depot = CreateUncachedDepot();

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });

        var hostsUsed = serversUsed.Select(e => e.Host).ToList();
        Assert.Equal(3, hostsUsed.Count);
        Assert.Equal(3, hostsUsed.Distinct().Count());
        Assert.DoesNotContain(pool.AvailableServerEndpoints, e => hostsUsed.Contains(e.Host));
        Assert.Equal(5, pool.AvailableServerEndpoints.Count);
        Assert.Empty(manifests);
        Assert.Same(depot, Assert.Single(skippedDepots));
    }

    // Dropped servers are left out of every refill, so once every server Steam lists has been dropped the
    // refill would come back empty and the daemon would have no CDN until it was restarted.
    [Fact]
    public async Task CdnPoolWithItsOnlyServerDropped_OffersItAgain()
    {
        var pool = new CdnPool(new TestConsole(), () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        await pool.PopulateAvailableServersAsync();
        Assert.True(pool.AvailableServerEndpoints.TryPop(out var server));

        await pool.DiscardConnectionAsync(server);

        Assert.Equal("cdn-0", Assert.Single(pool.AvailableServerEndpoints).Host);
    }

    // The download delegate used to be called outside the try, so a client that threw before returning its task
    // skipped the finally and the connection was never returned.
    [Fact]
    public async Task ManifestClientThrowingBeforeReturningATask_StillReturnsTheConnection()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var handler = new ManifestHandler(
            console,
            pool,
            _ => Task.FromResult(1UL),
            (_, _, _) => throw new InvalidOperationException("The CDN client is not ready"));
        var depot = CreateUncachedDepot();

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(new List<DepotInfo> { depot });

        Assert.Equal(5, pool.AvailableServerEndpoints.Count);
        Assert.Empty(manifests);
        Assert.Same(depot, Assert.Single(skippedDepots));
    }

    // Chunk requests go through the cache with the CDN as the Host header, so a 5xx or a timeout is that CDN not
    // answering, while a 404 is a chunk no server has. Dropping the server on any failure stripped a healthy pool
    // down over a long download, and nothing ever refilled it.
    [Theory]
    [InlineData(HttpStatusCode.NotFound, false)]
    [InlineData(HttpStatusCode.ServiceUnavailable, true)]
    public async Task ChunkDownloadFailure_DropsTheServerOnlyWhenItIsTheServersFault(HttpStatusCode status, bool serverDropped)
    {
        var console = new TestConsole();
        var steamHosts = Enumerable.Range(0, 6).Select(i => $"cdn-{i}").ToList();
        var pool = new CdnPool(console, () => Task.FromResult(steamHosts.Select(CreateCdnServer).ToArray()));
        // Holding only the minimum, so a drop has to ask Steam for more.
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(steamHosts.Take(5).Select(CreateCdnServer));
        var server = pool.AvailableServerEndpoints.First();
        using var handler = new DownloadHandler(console, pool);
        var cache = new TcpListener(IPAddress.Loopback, 0);
        cache.Start();
        // The cache address is resolved from DNS in InitializeAsync, which this test does not run.
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, $"127.0.0.1:{((IPEndPoint)cache.LocalEndpoint).Port}");
        var answer = Task.Run(async () =>
        {
            using var client = await cache.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            await stream.ReadAsync(new byte[4096]);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {(int)status} {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        });
        var failedRequests = new ConcurrentBag<QueuedRequest>();

        await console.Progress().StartAsync(async ctx =>
        {
            failedRequests = await handler.AttemptDownloadAsync(
                ctx,
                "Downloading..",
                new List<QueuedRequest> { default },
                new DownloadArguments { MaxConcurrentRequests = 1 });
        });
        await answer;
        cache.Stop();

        Assert.Single(failedRequests);
        Assert.Equal(!serverDropped, pool.AvailableServerEndpoints.Any(e => e.Host == server.Host));
        Assert.Equal(5, pool.AvailableServerEndpoints.Count);
    }

    // A cache that answers nothing still had every queued chunk walked, one per-request timeout at a time, and a
    // queue holds tens of thousands of them, so a dead cache meant hours of silence. The walk now stops once two
    // full waves have failed without a single byte arriving.
    [Fact(Timeout = 60_000)]
    public async Task ChunkDownload_AbandonsTheQueueOnceTwoWavesFailWithNothingTransferred()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { CreateCdnServer("cdn-0") });
        using var handler = new DownloadHandler(console, pool);
        using var cache = new CacheListener(_ => HttpStatusCode.ServiceUnavailable);
        // The cache address is resolved from DNS in InitializeAsync, which this test does not run.
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, cache.Address);

        await console.Progress().StartAsync(async ctx =>
        {
            var exception = await Assert.ThrowsAsync<TimeoutException>(() => handler.AttemptDownloadAsync(
                ctx,
                "Downloading..",
                Enumerable.Range(0, 30).Select(_ => default(QueuedRequest)).ToList(),
                new DownloadArguments { MaxConcurrentRequests = 2 }));

            Assert.Contains("not one byte arrived", exception.Message, StringComparison.Ordinal);
            Assert.Contains("cdn-0", exception.Message, StringComparison.Ordinal);
            Assert.Contains(cache.Address, exception.Message, StringComparison.Ordinal);
        });

        // The point of the rule: the length of the queue is no longer a multiplier on the time to fail.
        Assert.True(cache.Served < 30, $"the queue should have been abandoned, but {cache.Served} of 30 requests were sent");
    }

    // The guard against firing on a download that works: one failed wave followed by a recovery must still finish.
    // This passes with and without the abandon rule, because code that never abandons cannot fail an assertion
    // that it did not abandon. It is here to prove the rule cannot break a working download.
    [Fact(Timeout = 60_000)]
    public async Task ChunkDownload_DoesNotAbandonWhenAFailedWaveRecovers()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { CreateCdnServer("cdn-0") });
        using var handler = new DownloadHandler(console, pool);
        // Exactly one wave fails, so the failure count can never reach the two wave threshold of 8.
        using var cache = new CacheListener(served => served < 4 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, cache.Address);

        var failedRequests = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx =>
        {
            failedRequests = await handler.AttemptDownloadAsync(
                ctx,
                "Downloading..",
                Enumerable.Range(0, 20).Select(_ => default(QueuedRequest)).ToList(),
                new DownloadArguments { MaxConcurrentRequests = 4 });
        });

        Assert.Equal(4, failedRequests.Count);
        Assert.Equal(20, cache.Served);
    }

    // A source that started failing after the first successes had the rest of the queue walked as failures, and
    // the retry pass then fetched all of them again.  The walk now stops once two waves fail in a row, before or
    // after a success, and a pass that had a success hands its failed and unsent requests to the retry pass.
    [Fact(Timeout = 60_000)]
    public async Task ChunkDownload_StopsOnceTwoWavesFailInARowAfterASuccess()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { CreateCdnServer("cdn-0") });
        using var handler = new DownloadHandler(console, pool);
        using var cache = new CacheListener(served => served < 6 ? HttpStatusCode.OK : HttpStatusCode.ServiceUnavailable);
        // The cache address is resolved from DNS in InitializeAsync, which this test does not run.
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, cache.Address);

        var failedRequests = new ConcurrentBag<QueuedRequest>();
        await console.Progress().StartAsync(async ctx =>
        {
            failedRequests = await handler.AttemptDownloadAsync(
                ctx,
                "Downloading..",
                Enumerable.Range(0, 40).Select(_ => default(QueuedRequest)).ToList(),
                new DownloadArguments { MaxConcurrentRequests = 2 });
        });

        Assert.True(cache.Served < 40, $"the pass should have stopped, but {cache.Served} of 40 requests were sent");
        Assert.Equal(40 - 6, failedRequests.Count);
    }

    // The guard for the stop above: a pass that stopped after a success has to end in a retry that finishes the
    // download, not a failed app.  The first pass stops at its fourth failure in a row, and the cache serves again
    // before the retries run.  This passes with and without the stop, like the guard above it.
    [Fact(Timeout = 60_000)]
    public async Task ChunkDownload_RetriesAfterAStopThatFollowedASuccess()
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { CreateCdnServer("cdn-0") });
        using var handler = new DownloadHandler(console, pool);
        using var cache = new CacheListener(served => served is >= 6 and < 12 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);
        // The cache address is resolved from DNS in InitializeAsync, which this test does not run.
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, cache.Address);

        var requests = Enumerable.Range(0, 40).Select(_ => default(QueuedRequest)).ToList();
        Assert.True(await handler.DownloadQueuedChunksAsync(requests, new DownloadArguments { MaxConcurrentRequests = 2 }));
    }

    // This request has no expected length, so the read loop cannot tell that the body ended early.  This pins that the
    // HTTP stack reports it, for a Content-Length body and for a chunked body without its last chunk.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChunkDownload_CountsABodyCutShortAsAFailedRequest(bool chunked)
    {
        var console = new TestConsole();
        var pool = new CdnPool(console, () => Task.FromResult(new[] { CreateCdnServer("cdn-0") }));
        pool.AvailableServerEndpoints = new ConcurrentStack<Server>(new[] { CreateCdnServer("cdn-0") });
        using var handler = new DownloadHandler(console, pool);
        var cache = new TcpListener(IPAddress.Loopback, 0);
        cache.Start();
        // The cache address is resolved from DNS in InitializeAsync, which this test does not run.
        typeof(DownloadHandler).GetField("_lancacheAddress", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(handler, $"127.0.0.1:{((IPEndPoint)cache.LocalEndpoint).Port}");
        var answer = Task.Run(async () =>
        {
            using var client = await cache.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            await stream.ReadAsync(new byte[4096]);
            if (chunked)
            {
                // One 32768-byte chunk (8000 in hex) and no final zero-length chunk.
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8000\r\n"));
                await stream.WriteAsync(new byte[32768]);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("\r\n"));
            }
            else
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"));
                await stream.WriteAsync(new byte[32768]);
            }
        });
        var failedRequests = new ConcurrentBag<QueuedRequest>();

        await console.Progress().StartAsync(async ctx =>
        {
            failedRequests = await handler.AttemptDownloadAsync(
                ctx,
                "Downloading..",
                new List<QueuedRequest> { default },
                new DownloadArguments { MaxConcurrentRequests = 1 });
        });
        await answer;
        cache.Stop();

        var failed = Assert.Single(failedRequests);
        Assert.NotNull(failed.LastFailureReason);
    }

    [Fact]
    public async Task ManifestRequestCodeFailure_RemovesOnlyBrokenDepot()
    {
        var attempts = 0;
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ =>
            {
                attempts++;
                return Task.FromResult(0UL);
            },
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var healthyDepot = CreateCachedDepot();
        var brokenDepot = CreateUncachedDepot();
        var depots = new List<DepotInfo> { healthyDepot, brokenDepot };

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(depots);

        Assert.Single(manifests);
        Assert.Same(healthyDepot, Assert.Single(depots));
        Assert.Same(brokenDepot, Assert.Single(skippedDepots));
        Assert.Equal(3, attempts);

        File.Delete(healthyDepot.ManifestFileName);
    }

    [Fact]
    public async Task EveryManifestFailing_LeavesNoDepotsAndReportsEverySkip()
    {
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var depots = new List<DepotInfo> { CreateUncachedDepot(), CreateUncachedDepot() };

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(depots);

        // This is the state the status path guards against, an app whose depot list emptied out while
        // fetching manifests has nothing left to compare and would otherwise read as up to date
        Assert.Empty(manifests);
        Assert.Empty(depots);
        Assert.Equal(2, skippedDepots.Count);
    }

    [Fact]
    public async Task ManifestFailureForOneDepot_KeepsTheAppFromReportingUpToDate()
    {
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var cachedDepot = CreateCachedDepot();
        var secondCachedDepot = CreateCachedDepot();
        var updatedDepot = CreateUncachedDepot();
        var depots = new List<DepotInfo> { cachedDepot, secondCachedDepot, updatedDepot };
        var depotHandler = new DepotHandler(console, new Steam3Session(null), null, null);
        depotHandler.SetCachedManifests(new[]
        {
            (cachedDepot.DepotId, cachedDepot.ManifestId!.Value),
            (secondCachedDepot.DepotId, secondCachedDepot.ManifestId!.Value)
        });

        var (_, skippedDepots) = await handler.GetAllManifestsAsync(depots);

        // Everything left in the list is cached, so the list on its own says the app is up to date.
        // The skipped depot is the only thing that keeps the app from being counted that way.
        Assert.True(depotHandler.AppIsUpToDate(depots));
        Assert.Same(updatedDepot, Assert.Single(skippedDepots));

        File.Delete(cachedDepot.ManifestFileName);
        File.Delete(secondCachedDepot.ManifestFileName);
    }

    [Fact]
    public async Task ManifestTransportFailure_SkipsOnlyTheBrokenDepot()
    {
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ => throw new SteamKitWebRequestException("404 Not Found", new HttpResponseMessage(HttpStatusCode.NotFound)),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var healthyDepot = CreateCachedDepot();
        var brokenDepot = CreateUncachedDepot();
        var depots = new List<DepotInfo> { healthyDepot, brokenDepot };

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(depots);

        Assert.Single(manifests);
        Assert.Same(healthyDepot, Assert.Single(depots));
        Assert.Same(brokenDepot, Assert.Single(skippedDepots));

        File.Delete(healthyDepot.ManifestFileName);
    }

    [Fact]
    public async Task UnreadableCachedManifest_IsDeletedAndRequestedAgain()
    {
        var attempts = 0;
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            _ =>
            {
                attempts++;
                return Task.FromResult(0UL);
            },
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var depot = CreateUncachedDepot();
        File.WriteAllBytes(depot.ManifestFileName, new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
        var depots = new List<DepotInfo> { depot };

        var (manifests, skippedDepots) = await handler.GetAllManifestsAsync(depots);

        Assert.False(File.Exists(depot.ManifestFileName));
        Assert.Equal(3, attempts);
        Assert.Empty(manifests);
        Assert.Same(depot, Assert.Single(skippedDepots));
    }

    [Fact]
    public async Task VtolDlcDepot_RequestsManifestWithDlcAppId()
    {
        uint requestedAppId = 0;
        uint requestedDepotId = 0;
        var console = new TestConsole();
        var handler = new ManifestHandler(
            console,
            new CdnPool(console, new ConcurrentStack<Server>()),
            depot =>
            {
                requestedAppId = depot.ManifestRequestAppId;
                requestedDepotId = depot.DepotId;
                return Task.FromResult(0UL);
            },
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var depotKey = new KeyValue("1770480")
        {
            Children =
            {
                new KeyValue("dlcappid", "1770480"),
                new KeyValue("manifests")
                {
                    Children = { new KeyValue("public", "2836902461265788005") }
                }
            }
        };
        var depot = new DepotInfo(depotKey, 1770480);
        depot.AttachToParentApp(667970, 1770480);
        var depots = new List<DepotInfo> { depot };

        await handler.GetAllManifestsAsync(depots);

        Assert.Equal(1770480U, requestedAppId);
        Assert.Equal(1770480U, requestedDepotId);
        Assert.Equal(1770480U, depot.LicenseAppId);
    }

    [Fact]
    public async Task ManifestDownload_PropagatesCallerCancellation_AndDefersConnectionReuse()
    {
        var downloadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new TestConsole();
        var server = new Server();
        var pool = new CdnPool(console, new ConcurrentStack<Server>(new[] { server }));
        var handler = new ManifestHandler(
            console,
            pool,
            _ => Task.FromResult(1UL),
            (_, _, _) =>
            {
                downloadStarted.TrySetResult();
                return response.Task;
            });
        using var cancellation = new CancellationTokenSource();

        var requestTask = handler.GetAllManifestsAsync(
            new List<DepotInfo> { CreateUncachedDepot() },
            cancellation.Token);
        await downloadStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => requestTask);
        Assert.Empty(pool.AvailableServerEndpoints);

        response.TrySetCanceled();

        // The connection comes back from a continuation on the download task, so it is not returned on this thread
        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (pool.AvailableServerEndpoints.IsEmpty && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }
        Assert.Single(pool.AvailableServerEndpoints);
    }

    // The manifest download ran on the one-at-a-time Steam request chain, so every account request waited behind
    // it, and a download that ran past the chain's timeout made the session refuse every request until the next
    // sign-in.  It is an HTTP request to a CDN edge with the CDN client's own timeouts, so it runs beside the chain.
    // SteamKit's CDN client takes its HttpClient from the Steam configuration, which is the stand-in edge here.
    [Fact(Timeout = 60_000)]
    public async Task ManifestDownload_RunsBesideTheSteamRequestChain()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(console, requestTimeout: TimeSpan.FromSeconds(1));
        var downloadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        // Answers after 2 s, past the chain's 1 s timeout.
        var edge = new CdnAuthorizationTests.CallbackHandler(async _ =>
        {
            downloadStarted.TrySetResult();
            await Task.Delay(TimeSpan.FromSeconds(2));
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        using var cdnClient = new Client(new SteamClient(SteamConfiguration.Create(configuration => configuration.WithHttpClientFactory(_ => new HttpClient(edge)))));
        typeof(Steam3Session).GetField(nameof(Steam3Session.CdnClient))!.SetValue(session, cdnClient);
        var handler = new ManifestHandler(console, new CdnPool(console, new ConcurrentStack<Server>()), session);
        var downloadManifestAsync = (Func<DepotInfo, ulong, Server, string, Task<DepotManifest>>)PrivateField(handler, "_downloadManifestAsync").GetValue(handler)!;

        var download = downloadManifestAsync(CreateUncachedDepot(), 1, (Server)new DnsEndPoint("cdn.invalid", 80), null!);
        await downloadStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var accountRequest = session.RequestAsync(() => Task.FromResult(1));

        Assert.Same(accountRequest, await Task.WhenAny(accountRequest, download));
        Assert.Equal(1, await accountRequest);
        await Assert.ThrowsAsync<SteamKitWebRequestException>(() => download);
        Assert.Equal(2, await session.RequestAsync(() => Task.FromResult(2)));
    }

    // Off the chain, the run still tracks the manifest download, so a canceled run waits for the call it already
    // sent before it ends rather than leaving that call running behind it.
    [Fact]
    public async Task ManifestDownload_KeepsItsRunFromEndingUntilItFinishes()
    {
        var downloadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<DepotManifest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new TestConsole();
        var pool = new CdnPool(console, new ConcurrentStack<Server>(new[] { new Server() }));
        var handler = new ManifestHandler(console, pool, _ => Task.FromResult(1UL), (_, _, _) =>
        {
            downloadStarted.TrySetResult();
            return response.Task;
        });
        using var budget = new RequestBudget(1);
        var options = new RunOptions { AppIds = ["1"], MaxConcurrency = 1 };
        var run = new PrefillRun(options, new RunProgress(Guid.NewGuid().ToString("D"), "instance-1", options), budget, new ItemClaims());
        PrefillRun.Current.Value = run;
        using var cancellation = new CancellationTokenSource();

        var manifests = handler.GetAllManifestsAsync(new List<DepotInfo> { CreateUncachedDepot() }, cancellation.Token);
        await downloadStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => manifests);
        var drain = run.ReleaseAsync();

        await Assert.ThrowsAsync<TimeoutException>(() => drain.WaitAsync(TimeSpan.FromMilliseconds(200)));
        response.TrySetCanceled();
        await drain.WaitAsync(TimeSpan.FromSeconds(5));
    }

    // Select games during a size estimate, end to end over the daemon's socket: the estimate's manifest download
    // stalls, and the owned-games and cache-status commands sent on the same connection still answer, the cache
    // check within its deadline and with no game cut off by it.  The frame reader and the command lanes are in the
    // path, as they are for the manager.
    [Fact(Timeout = 60_000)]
    public async Task OwnedGamesAndCacheStatusAnswerOverTheSocketWhileAnEstimateStalls()
    {
        var port = GetFreeTcpPort();
        using var harness = new ConcurrentPrefillTests.ManagerHarness(port: port);
        harness.AddGame(4100);
        var checkedGame = harness.AddGame(4101);
        await harness.Commands.StartAsync();
        using var client = await ConnectAndSyncAsync(port);
        var stream = client.GetStream();

        await WriteRequestAsync(stream, new CommandRequest { Id = "select", Type = "set-selected-apps", Parameters = new() { ["appIds"] = "[4100]" } });
        Assert.True((await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2))).Success);
        await WriteRequestAsync(stream, new CommandRequest { Id = "estimate", Type = "get-selected-apps-status" });
        await harness.ManifestRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await WriteRequestAsync(stream, new CommandRequest { Id = "owned", Type = "get-owned-games" });
        var owned = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        // The next reply on the connection is this one and not the estimate's, so the stall is still in place.
        Assert.Equal("owned", owned.Id);
        Assert.True(owned.Success, owned.Error);

        var depot = checkedGame.Depots[0];
        await WriteRequestAsync(stream, new CommandRequest
        {
            Id = "cache",
            Type = "check-cache-status",
            Parameters = new()
            {
                ["cacheStatusVersion"] = "2",
                ["appIds"] = "[4101]",
                ["cachedDepots"] = JsonSerializer.Serialize(
                    new List<CachedDepotInput> { new() { AppId = 4101, DepotId = depot.DepotId, ManifestId = depot.ManifestId!.Value } },
                    DaemonSerializationContext.Default.ListCachedDepotInput),
                ["scope"] = JsonSerializer.Serialize(
                    new List<CacheAppScope> { new() { AppId = 4101, Authority = CacheAuthority.Snapshot } },
                    DaemonSerializationContext.Default.ListCacheAppScope),
                ["expiresAtUtc"] = DateTimeOffset.UtcNow.AddSeconds(3).ToString("O")
            }
        });
        var cache = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal("cache", cache.Id);
        Assert.True(cache.Success, cache.Error);
        var result = Assert.IsType<JsonElement>(cache.Data).Deserialize(DaemonSerializationContext.Default.CacheStatusResult)!;
        var status = Assert.Single(result.Apps);
        Assert.Equal(4101u, status.AppId);
        Assert.Null(status.Reason);
        Assert.Equal(CacheOutcome.Current, status.Outcome);
    }

    [Fact]
    public async Task AppStatus_WhenEveryManifestFails_IsNotReportedUpToDate()
    {
        var console = new TestConsole();
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(123);

        var appKeyValues = new KeyValue
        {
            Children =
            {
                new KeyValue("common")
                {
                    Children = { new KeyValue("type", "game") }
                }
            }
        };
        var app = new AppInfo(steam3, 222, appKeyValues);
        app.Depots.Add(new DepotInfo(new KeyValue("0"), 222)
        {
            DepotId = 123,
            ManifestId = unchecked((ulong)Random.Shared.NextInt64(1, long.MaxValue))
        });

        var appInfoHandler = new Mock<AppInfoHandler>(console, steam3, steam3.LicenseManager);
        appInfoHandler.Setup(e => e.RetrieveAppMetadataAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.CompletedTask);
        appInfoHandler.Setup(e => e.GetAvailableGamesByIdAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(new List<AppInfo> { app }));
        appInfoHandler.Setup(e => e.GetAppInfoAsync(
                          It.IsAny<uint>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(app));

        // A pool holding the minimum server count keeps the status path from requesting CDNs from Steam
        var cdnPool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manifestHandler = new ManifestHandler(
            console,
            cdnPool,
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var steamManager = new SteamManager(
            console,
            new DownloadArguments(),
            steam3,
            cdnPool: cdnPool,
            appInfoHandler: appInfoHandler.Object,
            depotHandler: new DepotHandler(steam3, appInfoHandler.Object, manifestHandler));

        var appStatuses = await steamManager.GetSelectedAppsStatusAsync(new List<uint> { 222 });

        var status = Assert.Single(appStatuses);
        Assert.False(status.IsUpToDate);
        Assert.Equal("Failed to calculate size", status.UnavailableReason);
        Assert.Equal("size-failed", status.UnavailableReasonCode);
    }

    [Fact]
    public async Task AppStatus_WhenOneManifestFails_IsNotReportedUpToDate()
    {
        var console = new TestConsole();
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        var cachedDepot = CreateCachedDepot();
        var brokenDepot = CreateUncachedDepot();
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        foreach (var depot in new[] { cachedDepot, brokenDepot })
        {
            steam3.LicenseManager._userLicenses.OwnedAppIds.Add(depot.LicenseAppId);
            steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(depot.DepotId);
        }

        var appKeyValues = new KeyValue
        {
            Children =
            {
                new KeyValue("common")
                {
                    Children = { new KeyValue("type", "game") }
                }
            }
        };
        var app = new AppInfo(steam3, 222, appKeyValues);
        app.Depots.Add(cachedDepot);
        app.Depots.Add(brokenDepot);

        var appInfoHandler = new Mock<AppInfoHandler>(console, steam3, steam3.LicenseManager);
        appInfoHandler.Setup(e => e.RetrieveAppMetadataAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.CompletedTask);
        appInfoHandler.Setup(e => e.GetAvailableGamesByIdAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(new List<AppInfo> { app }));
        appInfoHandler.Setup(e => e.GetAppInfoAsync(
                          It.IsAny<uint>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(app));

        var cdnPool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manifestHandler = new ManifestHandler(
            console,
            cdnPool,
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var depotHandler = new DepotHandler(steam3, appInfoHandler.Object, manifestHandler);
        // The depot that keeps its manifest is already cached, so the depots left in the list say the app is up to date
        depotHandler.SetCachedManifests(new[] { (cachedDepot.DepotId, cachedDepot.ManifestId!.Value) });
        var steamManager = new SteamManager(
            console,
            new DownloadArguments(),
            steam3,
            cdnPool: cdnPool,
            appInfoHandler: appInfoHandler.Object,
            depotHandler: depotHandler);

        var appStatuses = await steamManager.GetSelectedAppsStatusAsync(new List<uint> { 222 });

        // One depot could not be fetched, so the app is incomplete and a prefill would have to run again
        var status = Assert.Single(appStatuses);
        Assert.False(status.IsUpToDate);

        File.Delete(cachedDepot.ManifestFileName);
    }

    [Fact]
    public async Task PrefillTwice_CountsOnlyTheSecondRun_AndNamesTheFailedApp()
    {
        // In daemon mode one manager serves every prefill command, and the summary used to be created
        // once with it. A second run therefore reported the first run's counts as well: a one-game
        // prefill could answer "4 updated, 13 failed", and the failure count climbed forever, so a
        // caller could not tell what THIS run did. The reason was invisible too, because the per-app
        // handler wrote it only to the console and the log file, never to the progress channel.
        var console = new TestConsole();
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        var brokenDepot = CreateUncachedDepot();
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(brokenDepot.LicenseAppId);
        steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(brokenDepot.DepotId);

        var appKeyValues = new KeyValue
        {
            Children =
            {
                new KeyValue("common")
                {
                    Children = { new KeyValue("type", "game") }
                }
            }
        };
        var app = new AppInfo(steam3, 222, appKeyValues);
        app.Depots.Add(brokenDepot);

        var appInfoHandler = new Mock<AppInfoHandler>(console, steam3, steam3.LicenseManager);
        appInfoHandler.Setup(e => e.RetrieveAppMetadataAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.CompletedTask);
        appInfoHandler.Setup(e => e.GetAvailableGamesByIdAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(new List<AppInfo> { app }));
        appInfoHandler.Setup(e => e.GetAppInfoAsync(
                          It.IsAny<uint>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(app));

        var cdnPool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manifestHandler = new ManifestHandler(
            console,
            cdnPool,
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));

        var progress = new CallbackProgress();
        PrefillSummary? summary = null;
        progress.PrefillCompleted += completed => summary = completed;

        var steamManager = new SteamManager(
            console,
            new DownloadArguments(),
            steam3,
            progress,
            cdnPool: cdnPool,
            appInfoHandler: appInfoHandler.Object,
            depotHandler: new DepotHandler(steam3, appInfoHandler.Object, manifestHandler));

        await steamManager.DownloadMultipleAppsAsync(false, false, null, true);
        Assert.Equal(1, summary!.FailedApps);

        // The same manager, a second command. One app failed on this run, so the summary reports one,
        // not the two it has now seen in total.
        await steamManager.DownloadMultipleAppsAsync(false, false, null, true);
        Assert.Equal(1, summary!.FailedApps);
        Assert.Equal(1, summary.TotalApps);
    }

    [Fact]
    public async Task PrefillWhenEveryManifestFails_CountsTheAppAsFailed()
    {
        var console = new TestConsole();
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        var brokenDepot = CreateUncachedDepot();
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(brokenDepot.LicenseAppId);
        steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(brokenDepot.DepotId);

        var appKeyValues = new KeyValue
        {
            Children =
            {
                new KeyValue("common")
                {
                    Children = { new KeyValue("type", "game") }
                }
            }
        };
        var app = new AppInfo(steam3, 222, appKeyValues);
        app.Depots.Add(brokenDepot);

        var appInfoHandler = new Mock<AppInfoHandler>(console, steam3, steam3.LicenseManager);
        appInfoHandler.Setup(e => e.RetrieveAppMetadataAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.CompletedTask);
        appInfoHandler.Setup(e => e.GetAvailableGamesByIdAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(new List<AppInfo> { app }));
        appInfoHandler.Setup(e => e.GetAppInfoAsync(
                          It.IsAny<uint>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(app));

        var cdnPool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manifestHandler = new ManifestHandler(
            console,
            cdnPool,
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));

        var progress = new CallbackProgress();
        AppDownloadResult? appResult = null;
        PrefillSummary? summary = null;
        progress.AppCompleted += (_, result) => appResult = result;
        progress.PrefillCompleted += completed => summary = completed;

        var steamManager = new SteamManager(
            console,
            new DownloadArguments(),
            steam3,
            progress,
            cdnPool: cdnPool,
            appInfoHandler: appInfoHandler.Object,
            depotHandler: new DepotHandler(steam3, appInfoHandler.Object, manifestHandler));

        await steamManager.DownloadMultipleAppsAsync(false, false, null, true);

        // The only depot was dropped while fetching manifests, which empties the list.  That empty list is a
        // manifest failure and not a filter that excluded everything, so the app has to be counted as failed
        Assert.Equal(AppDownloadResult.Failed, appResult);
        Assert.NotNull(summary);
        Assert.Equal(1, summary!.FailedApps);
    }

    [Fact]
    public async Task PrefillWhenOneManifestFails_CountsTheAppAsFailed()
    {
        var console = new TestConsole();
        using var steam3 = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(steam3, true);
        var cachedDepot = CreateCachedDepot();
        var brokenDepot = CreateUncachedDepot();
        steam3.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        foreach (var depot in new[] { cachedDepot, brokenDepot })
        {
            steam3.LicenseManager._userLicenses.OwnedAppIds.Add(depot.LicenseAppId);
            steam3.LicenseManager._userLicenses.OwnedDepotIds.Add(depot.DepotId);
        }

        var appKeyValues = new KeyValue
        {
            Children =
            {
                new KeyValue("common")
                {
                    Children = { new KeyValue("type", "game") }
                }
            }
        };
        var app = new AppInfo(steam3, 222, appKeyValues);
        app.Depots.Add(cachedDepot);
        app.Depots.Add(brokenDepot);

        var appInfoHandler = new Mock<AppInfoHandler>(console, steam3, steam3.LicenseManager);
        appInfoHandler.Setup(e => e.RetrieveAppMetadataAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.CompletedTask);
        appInfoHandler.Setup(e => e.GetAvailableGamesByIdAsync(
                          It.IsAny<List<uint>>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(new List<AppInfo> { app }));
        appInfoHandler.Setup(e => e.GetAppInfoAsync(
                          It.IsAny<uint>(),
                          It.IsAny<CancellationToken>()))
                      .Returns(Task.FromResult(app));

        var cdnPool = new CdnPool(console, new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manifestHandler = new ManifestHandler(
            console,
            cdnPool,
            _ => Task.FromResult(0UL),
            (_, _, _) => throw new InvalidOperationException("Manifest download should not start without a request code."));
        var depotHandler = new DepotHandler(steam3, appInfoHandler.Object, manifestHandler);
        // The surviving depot is already cached, so the up to date check would claim the whole app is done
        depotHandler.SetCachedManifests(new[] { (cachedDepot.DepotId, cachedDepot.ManifestId!.Value) });

        var progress = new CallbackProgress();
        AppDownloadResult? appResult = null;
        PrefillSummary? summary = null;
        bool appStarted = false;
        progress.AppCompleted += (_, result) => appResult = result;
        progress.PrefillCompleted += completed => summary = completed;
        progress.AppStarted += _ => appStarted = true;
        using var cache = new CacheListener(_ => HttpStatusCode.OK);

        var steamManager = new SteamManager(
            console,
            new DownloadArguments(),
            steam3,
            progress,
            cdnPool: cdnPool,
            appInfoHandler: appInfoHandler.Object,
            depotHandler: depotHandler,
            download: sink => new DownloadHandler(console, cdnPool, new SocketsHttpHandler(), cache.Address, sink));

        await steamManager.DownloadMultipleAppsAsync(false, false, null, true);

        // One depot of two could not be fetched, so the app is incomplete no matter how cached its siblings are
        Assert.True(appStarted);
        Assert.Equal(AppDownloadResult.Failed, appResult);
        Assert.NotNull(summary);
        Assert.Equal(1, summary!.FailedApps);
        Assert.Equal(0, summary.AlreadyUpToDate);
        Assert.Equal(0, summary.UpdatedApps);

        File.Delete(cachedDepot.ManifestFileName);
    }

    [Fact]
    public async Task PerAppDownload_CallerCancellationIsNotCountedAsFailure()
    {
        var downloadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cancellation = new CancellationTokenSource();
        var failureCount = 0;

        var downloadTask = SteamManager.DownloadAppsAsync(
            new[] { 1 },
            async (_, token) =>
            {
                downloadStarted.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            },
            (_, _) => failureCount++,
            cancellation.Token);
        await downloadStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => downloadTask);
        Assert.Equal(0, failureCount);
    }

    [Fact]
    public async Task CacheStatusUsesRequestedAppsAndGlobalPhysicalPairs()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);

        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        var sharedDepot = new DepotInfo(new KeyValue("0"), 222) { DepotId = 100, ManifestId = 1000 };
        var uniqueDepot = new DepotInfo(new KeyValue("0"), 222) { DepotId = 200, ManifestId = 2000 };
        app.Depots.Add(sharedDepot);
        app.Depots.Add(uniqueDepot);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(sharedDepot.DepotId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(uniqueDepot.DepotId);

        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var depotHandler = new DepotHandler(session, apps.Object, new ManifestHandler(console, pool, session));
        var manager = new SteamManager(console, new DownloadArguments(), session,
            cdnPool: pool, appInfoHandler: apps.Object, depotHandler: depotHandler);
        var cachedDepots = new List<CachedDepotInput>
        {
            new() { AppId = 111, DepotId = sharedDepot.DepotId, ManifestId = sharedDepot.ManifestId!.Value },
            new() { AppId = 111, DepotId = sharedDepot.DepotId, ManifestId = sharedDepot.ManifestId!.Value },
            new() { AppId = 444, DepotId = sharedDepot.DepotId, ManifestId = 999 },
            new() { AppId = 333, DepotId = uniqueDepot.DepotId, ManifestId = uniqueDepot.ManifestId!.Value }
        };

        var legacy = await manager.CheckCacheStatusAsync(cachedDepots, appIds: new List<uint> { 222 });
        var legacyStatus = Assert.Single(legacy.Apps);
        Assert.True(legacyStatus.IsUpToDate);
        Assert.Null(legacyStatus.Outcome);
        Assert.Null(legacyStatus.Reason);
        Assert.NotNull(legacy.Message);
        Assert.Contains("1 apps up-to-date, 0 need updates", legacy.Message, StringComparison.Ordinal);

        var result = await manager.CheckCacheStatusAsync(
            cachedDepots,
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Snapshot }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);

        var status = Assert.Single(result.Apps);
        Assert.Equal(222U, status.AppId);
        Assert.True(status.IsUpToDate);
        Assert.Equal(CacheOutcome.Current, status.Outcome);
        Assert.Null(status.Reason);
        Assert.Equal(0, status.DownloadSize);
        Assert.Empty(status.OutdatedDepots);
        Assert.Null(result.Message);

        var absentPairs = await manager.CheckCacheStatusAsync(
            cachedDepots,
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Absent }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        Assert.Equal(CacheOutcome.Current, Assert.Single(absentPairs.Apps).Outcome);

        foreach (var authority in new[] { CacheAuthority.Snapshot, CacheAuthority.Empty })
        {
            var outdated = await manager.CheckCacheStatusAsync(
                new List<CachedDepotInput>(),
                appIds: new List<uint> { 222 },
                scope: new List<CacheAppScope> { new() { AppId = 222, Authority = authority } },
                expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
                version: 2);
            var outdatedStatus = Assert.Single(outdated.Apps);
            Assert.Equal(CacheOutcome.Outdated, outdatedStatus.Outcome);
            Assert.Null(outdatedStatus.Reason);
            Assert.Equal(2, outdatedStatus.OutdatedDepots.Count);
        }

        var absent = await manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Absent }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        Assert.Equal(CacheReason.NoCacheEvidence, Assert.Single(absent.Apps).Reason);

        depotHandler.SetCachedManifests(new[]
        {
            (sharedDepot.DepotId, sharedDepot.ManifestId!.Value),
            (uniqueDepot.DepotId, uniqueDepot.ManifestId!.Value)
        });
        var history = await manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Absent }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        Assert.Equal(CacheOutcome.Current, Assert.Single(history.Apps).Outcome);

        var emptyWithEvidence = await manager.CheckCacheStatusAsync(
            cachedDepots,
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Empty }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        Assert.Equal(CacheOutcome.Outdated, Assert.Single(emptyWithEvidence.Apps).Outcome);

        var snapshotWithoutPairs = await manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: new List<uint> { 222 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 222, Authority = CacheAuthority.Snapshot }
            },
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        Assert.Equal(CacheOutcome.Outdated, Assert.Single(snapshotWithoutPairs.Apps).Outcome);
    }

    [Fact]
    public async Task CacheStatusUsesRequestedOperatingSystems()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);

        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        var windowsDepot = new DepotInfo(new KeyValue("0"), 222)
        {
            DepotId = 100,
            ManifestId = 1000,
            SupportedOperatingSystems = new List<SteamPrefill.Models.Enums.OperatingSystem>
            {
                SteamPrefill.Models.Enums.OperatingSystem.Windows
            }
        };
        var linuxDepot = new DepotInfo(new KeyValue("0"), 222)
        {
            DepotId = 200,
            ManifestId = 2000,
            SupportedOperatingSystems = new List<SteamPrefill.Models.Enums.OperatingSystem>
            {
                SteamPrefill.Models.Enums.OperatingSystem.Linux
            }
        };
        app.Depots.Add(windowsDepot);
        app.Depots.Add(linuxDepot);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(windowsDepot.DepotId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(linuxDepot.DepotId);

        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manager = new SteamManager(
            console,
            new DownloadArguments
            {
                OperatingSystems = new List<SteamPrefill.Models.Enums.OperatingSystem>
                {
                    SteamPrefill.Models.Enums.OperatingSystem.Windows,
                    SteamPrefill.Models.Enums.OperatingSystem.Linux
                }
            },
            session,
            cdnPool: pool,
            appInfoHandler: apps.Object);
        var cachedDepots = new List<CachedDepotInput>
        {
            new() { AppId = 222, DepotId = windowsDepot.DepotId, ManifestId = windowsDepot.ManifestId!.Value }
        };
        var scope = new List<CacheAppScope>
        {
            new() { AppId = 222, Authority = CacheAuthority.Snapshot }
        };

        var allPlatforms = await manager.CheckCacheStatusAsync(
            cachedDepots,
            appIds: new List<uint> { 222 },
            scope: scope,
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);
        var windows = await manager.CheckCacheStatusAsync(
            cachedDepots,
            appIds: new List<uint> { 222 },
            scope: scope,
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2,
            operatingSystems: new List<SteamPrefill.Models.Enums.OperatingSystem>
            {
                SteamPrefill.Models.Enums.OperatingSystem.Windows
            });

        Assert.Equal(CacheOutcome.Outdated, Assert.Single(allPlatforms.Apps).Outcome);
        Assert.Equal(CacheOutcome.Current, Assert.Single(windows.Apps).Outcome);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CacheStatusReportsNoSingleHistoricalManifestWhenSeveralExist(bool reverse)
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        var depot = CreateCachedDepot();
        session.LicenseManager._userLicenses.OwnedAppIds.Add(depot.LicenseAppId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(depot.DepotId);
        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        app.Depots.Add(depot);
        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var depotHandler = new DepotHandler(session, apps.Object, new ManifestHandler(console, pool, session));
        depotHandler.SetCachedManifests(new[] { (depot.DepotId, depot.ManifestId!.Value) });
        var manager = new SteamManager(console, new DownloadArguments(), session,
            cdnPool: pool, appInfoHandler: apps.Object, depotHandler: depotHandler);
        var currentManifest = depot.ManifestId!.Value;
        var manifests = reverse
            ? new[] { currentManifest + 2, currentManifest + 1 }
            : new[] { currentManifest + 1, currentManifest + 2 };
        var cachedDepots = manifests.Select(manifest => new CachedDepotInput
        {
            AppId = 111,
            DepotId = depot.DepotId,
            ManifestId = manifest
        }).ToList();

        try
        {
            var emptyResult = await manager.CheckCacheStatusAsync(
                new List<CachedDepotInput>(), appIds: new List<uint> { 222 });
            Assert.False(Assert.Single(emptyResult.Apps).IsUpToDate);

            var result = await manager.CheckCacheStatusAsync(cachedDepots, appIds: new List<uint> { 222 });
            var status = Assert.Single(result.Apps);
            Assert.False(status.IsUpToDate);
            var outdated = Assert.Single(status.OutdatedDepots);
            Assert.Equal(0UL, outdated.CachedManifest);
            Assert.Equal(depot.ManifestId, outdated.CurrentManifest);
        }
        finally
        {
            File.Delete(depot.ManifestFileName);
        }
    }

    [Fact]
    public async Task SelectedStatusDistinguishesHistoryFromAnAuthoritativeSnapshot()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        var depot = CreateCachedDepot();
        session.LicenseManager._userLicenses.OwnedAppIds.Add(depot.LicenseAppId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(depot.DepotId);
        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        app.Depots.Add(depot);
        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var depotHandler = new DepotHandler(session, apps.Object, new ManifestHandler(console, pool, session));
        depotHandler.SetCachedManifests(new[] { (depot.DepotId, depot.ManifestId!.Value) });
        var arguments = new DownloadArguments();
        var manager = new SteamManager(console, arguments, session,
            cdnPool: pool, appInfoHandler: apps.Object, depotHandler: depotHandler);

        try
        {
            Assert.True(Assert.Single(await manager.GetSelectedAppsStatusAsync([222])).IsUpToDate);
            Assert.False(Assert.Single(await manager.GetSelectedAppsStatusAsync(
                [222], new List<CachedDepotInput>())).IsUpToDate);
            var globalSnapshot = new List<CachedDepotInput>
            {
                new()
                {
                    AppId = 111,
                    DepotId = depot.DepotId,
                    ManifestId = depot.ManifestId.Value
                }
            };
            Assert.True(Assert.Single(await manager.GetSelectedAppsStatusAsync(
                [222], globalSnapshot)).IsUpToDate);
            arguments.Force = true;
            Assert.False(Assert.Single(await manager.GetSelectedAppsStatusAsync(
                [222], globalSnapshot)).IsUpToDate);
        }
        finally
        {
            File.Delete(depot.ManifestFileName);
        }
    }

    // The prefill page's estimate is the sum of these sizes, so an app the run will skip has to count as nothing.
    [Fact]
    public async Task SelectedStatusLeavesAnUpToDateAppOutOfTheDownloadSize()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        var depot = CreateUncachedDepot();
        session.LicenseManager._userLicenses.OwnedAppIds.Add(depot.LicenseAppId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(depot.DepotId);
        var manifest = (Manifest)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(Manifest));
        typeof(Manifest).GetProperty(nameof(Manifest.Files))!.SetValue(manifest, new List<FileData> { new(new DepotManifest.FileData { Chunks = new List<DepotManifest.ChunkData> { new() { ChunkID = new byte[20], CompressedLength = 3 } } }) });
        typeof(Manifest).GetProperty(nameof(Manifest.DepotId))!.SetValue(manifest, depot.DepotId);
        typeof(Manifest).GetProperty(nameof(Manifest.Id))!.SetValue(manifest, depot.ManifestId!.Value);
        manifest.SaveToFile(depot.ManifestFileName);
        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        app.Depots.Add(depot);
        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var depotHandler = new DepotHandler(session, apps.Object, new ManifestHandler(console, pool, session));
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(api, "_steamManager").SetValue(api, new SteamManager(console, new DownloadArguments(), session,
            cdnPool: pool, appInfoHandler: apps.Object, depotHandler: depotHandler));
        PrivateField(api, "_isInitialized").SetValue(api, true);
        PrivateField(api, "_selectedAppsCache").SetValue(api, new List<uint> { 222 });

        try
        {
            var missing = await api.GetSelectedAppsStatusAsync(new List<CachedDepotInput>());
            Assert.False(Assert.Single(missing.Apps).IsUpToDate);
            Assert.Equal(3L, missing.TotalDownloadSize);

            var current = await api.GetSelectedAppsStatusAsync(new List<CachedDepotInput>
            {
                new() { AppId = 222, DepotId = depot.DepotId, ManifestId = depot.ManifestId.Value }
            });
            var status = Assert.Single(current.Apps);
            Assert.True(status.IsUpToDate);
            Assert.Equal(0L, status.DownloadSize);
            Assert.Equal(0L, current.TotalDownloadSize);
        }
        finally
        {
            File.Delete(depot.ManifestFileName);
        }
    }

    [Fact]
    public async Task CacheStatusVersionTwoReturnsEveryRequestedAppWithExactUnknownReasons()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);

        AppInfo CreateApp(uint appId)
        {
            session.LicenseManager._userLicenses.OwnedAppIds.Add(appId);
            return new AppInfo(session, appId, new KeyValue
            {
                Children =
                {
                    new KeyValue("common")
                    {
                        Children =
                        {
                            new KeyValue("type", "game"),
                            new KeyValue("name", $"App {appId}")
                        }
                    }
                }
            });
        }

        DepotInfo AddDepot(AppInfo app, uint depotId, ulong manifestId)
        {
            var depot = new DepotInfo(new KeyValue("0"), app.AppId)
            {
                DepotId = depotId,
                ManifestId = manifestId
            };
            app.Depots.Add(depot);
            session.LicenseManager._userLicenses.OwnedDepotIds.Add(depotId);
            return depot;
        }

        var noContent = CreateApp(101);
        var unsupported = CreateApp(102);
        var unsupportedDepot = AddDepot(unsupported, 1002, 2002);
        unsupportedDepot.SupportedOperatingSystems.Add(SteamPrefill.Models.Enums.OperatingSystem.Windows);
        var missingManifest = CreateApp(103);
        AddDepot(missingManifest, 1003, 0);
        var inspectionFailure = CreateApp(104);
        AddDepot(inspectionFailure, 1004, 2004);
        var available = new List<AppInfo> { noContent, unsupported, missingManifest, inspectionFailure };
        var byId = available.ToDictionary(app => app.AppId);

        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(available));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns((uint appId, CancellationToken _) => appId == inspectionFailure.AppId
                ? Task.FromException<AppInfo>(new InvalidOperationException("Injected inspection failure."))
                : Task.FromResult(byId[appId]));

        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var manager = new SteamManager(
            console,
            new DownloadArguments
            {
                OperatingSystems = new List<SteamPrefill.Models.Enums.OperatingSystem>
                {
                    SteamPrefill.Models.Enums.OperatingSystem.Linux
                }
            },
            session,
            cdnPool: pool,
            appInfoHandler: apps.Object);
        var requested = new List<uint> { 101, 102, 103, 104, 999 };
        var result = await manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: requested,
            scope: requested.Select(appId => new CacheAppScope
            {
                AppId = appId,
                Authority = CacheAuthority.Empty
            }).ToList(),
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
            version: 2);

        Assert.Equal(requested, result.Apps.Select(status => status.AppId));
        Assert.All(result.Apps, status =>
        {
            Assert.False(status.IsUpToDate);
            Assert.Equal(CacheOutcome.Unknown, status.Outcome);
            Assert.NotNull(status.Reason);
            Assert.Equal(0, status.DownloadSize);
        });
        Assert.Equal(CacheReason.NoContent, result.Apps.Single(status => status.AppId == 101).Reason);
        Assert.Equal(CacheReason.UnsupportedOs, result.Apps.Single(status => status.AppId == 102).Reason);
        Assert.Equal(CacheReason.ManifestUnavailable, result.Apps.Single(status => status.AppId == 103).Reason);
        Assert.Equal(CacheReason.InspectionFailed, result.Apps.Single(status => status.AppId == 104).Reason);
        Assert.Equal(CacheReason.MissingApp, result.Apps.Single(status => status.AppId == 999).Reason);
        Assert.Null(result.Message);

        var legacy = await manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: requested);
        Assert.Empty(legacy.Apps);
    }

    [Fact]
    public async Task CacheStatusReserveReturnsCompletedAndDeadlineRowsBeforeTransportCancellation()
    {
        var clock = new CacheStatusClock(new DateTimeOffset(2026, 9, 21, 0, 0, 0, TimeSpan.Zero));
        var expiresAtUtc = clock.GetUtcNow().AddSeconds(10);
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.UnionWith(new uint[] { 201, 202 });
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(1202);

        var completed = new AppInfo(session, 201, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        var blocked = new AppInfo(session, 202, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        blocked.Depots.Add(new DepotInfo(new KeyValue("0"), 202)
        {
            DepotId = 1202,
            ManifestId = 2202
        });

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { completed, blocked }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns(async (uint _, CancellationToken token) =>
            {
                entered.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return blocked;
            });

        var manager = new SteamManager(
            console,
            new DownloadArguments(),
            session,
            cdnPool: new CdnPool(console, new ConcurrentStack<Server>()),
            appInfoHandler: apps.Object,
            clock: clock);
        var inspection = manager.CheckCacheStatusAsync(
            new List<CachedDepotInput>(),
            appIds: new List<uint> { 201, 202 },
            scope: new List<CacheAppScope>
            {
                new() { AppId = 201, Authority = CacheAuthority.Empty },
                new() { AppId = 202, Authority = CacheAuthority.Empty }
            },
            expiresAtUtc: expiresAtUtc,
            version: 2);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(2));
        clock.Advance(TimeSpan.FromSeconds(8));
        var result = await inspection.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Null(result.Message);
        Assert.Equal(CacheReason.NoContent, result.Apps.Single(status => status.AppId == 201).Reason);
        Assert.Equal(CacheReason.DeadlineReached, result.Apps.Single(status => status.AppId == 202).Reason);
        Assert.Equal(expiresAtUtc - TimeSpan.FromSeconds(2), clock.GetUtcNow());
    }

    [Fact]
    public async Task UnresolvedLinkedDepotPreventsCurrentStatusAndSuccessfulCommit()
    {
        var console = new TestConsole();
        using var session = new Steam3Session(null);
        typeof(Steam3Session).GetField("_isAuthenticated", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(session, true);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(222);
        var validDepot = CreateCachedDepot();
        session.LicenseManager._userLicenses.OwnedAppIds.Add(validDepot.LicenseAppId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(validDepot.DepotId);
        var linkedDepot = new DepotInfo(new KeyValue("123")
        {
            Children = { new KeyValue("depotfromapp", "333") }
        }, 222);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(linkedDepot.LicenseAppId);
        session.LicenseManager._userLicenses.OwnedAppIds.Add(linkedDepot.ManifestRequestAppId);
        session.LicenseManager._userLicenses.OwnedDepotIds.Add(linkedDepot.DepotId);
        var app = new AppInfo(session, 222, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        app.Depots.Add(validDepot);
        app.Depots.Add(linkedDepot);
        var linkedApp = new AppInfo(session, 333, new KeyValue
        {
            Children = { new KeyValue("common") { Children = { new KeyValue("type", "game") } } }
        });
        var apps = new Mock<AppInfoHandler>(console, session, session.LicenseManager);
        apps.Setup(handler => handler.RetrieveAppMetadataAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        apps.Setup(handler => handler.GetAvailableGamesByIdAsync(
                It.IsAny<List<uint>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.FromResult(new List<AppInfo> { app }));
        apps.Setup(handler => handler.GetAppInfoAsync(It.IsAny<uint>(), It.IsAny<CancellationToken>()))
            .Returns((uint appId, CancellationToken _) => Task.FromResult(appId == 333 ? linkedApp : app));
        var pool = new CdnPool(console,
            new ConcurrentStack<Server>(Enumerable.Range(0, 5).Select(_ => new Server())));
        var successPath = Path.Combine(Path.GetTempPath(), "linked-depot-" + Guid.NewGuid().ToString("N") + ".json");
        var depotHandler = new DepotHandler(session, apps.Object,
            new ManifestHandler(console, pool, session), successPath);
        var progress = new CallbackProgress();
        AppDownloadResult? appResult = null;
        progress.AppCompleted += (_, result) => appResult = result;
        using var cache = new CacheListener(_ => HttpStatusCode.OK);
        var manager = new SteamManager(console, new DownloadArguments(), session, progress,
            cdnPool: pool, appInfoHandler: apps.Object, depotHandler: depotHandler,
            download: sink => new DownloadHandler(console, pool, new SocketsHttpHandler(), cache.Address, sink));
        var snapshot = new List<CachedDepotInput>
        {
            new()
            {
                AppId = 111,
                DepotId = validDepot.DepotId,
                ManifestId = validDepot.ManifestId!.Value
            }
        };

        try
        {
            Assert.False(Assert.Single(await manager.GetSelectedAppsStatusAsync([222], snapshot)).IsUpToDate);
            Assert.Empty((await manager.CheckCacheStatusAsync(
                snapshot, appIds: new List<uint> { 222 })).Apps);
            var versionTwo = await manager.CheckCacheStatusAsync(
                snapshot,
                appIds: new List<uint> { 222 },
                scope: new List<CacheAppScope>
                {
                    new() { AppId = 222, Authority = CacheAuthority.Snapshot }
                },
                expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5),
                version: 2);
            var versionTwoStatus = Assert.Single(versionTwo.Apps);
            Assert.Equal(CacheOutcome.Unknown, versionTwoStatus.Outcome);
            Assert.Equal(CacheReason.LinkedDepotUnavailable, versionTwoStatus.Reason);
            Assert.Null(versionTwo.Message);

            await manager.DownloadMultipleAppsAsync(
                false,
                false,
                null,
                false,
                appIds: [222],
                arguments: new DownloadArguments { Force = true });

            Assert.Equal(AppDownloadResult.Failed, appResult);
            Assert.False(depotHandler.AppIsUpToDate([validDepot]));
            Assert.False(File.Exists(successPath));
        }
        finally
        {
            File.Delete(validDepot.ManifestFileName);
            File.Delete(successPath);
        }
    }

    [Fact]
    public async Task AuthenticationLost_PushCarriesTheAuthLostCode()
    {
        var port = GetFreeTcpPort();
        using var commands = new SocketCommandInterface(port);
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(commands, "_api").SetValue(commands, api);
        await commands.StartAsync();
        using var client = await ConnectAndSyncAsync(port);
        var stream = client.GetStream();

        RaiseAuthenticationLost(commands, api, null);

        var frame = await ReadAuthStateAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("auth-state", frame.Type);
        Assert.Equal("awaiting-login", frame.Data!.State);
        Assert.Equal("auth-lost", frame.Data.ErrorCode);
    }

    [Fact]
    public async Task SignOutPushesOtherThanADrop_CarryNoErrorCode()
    {
        var port = GetFreeTcpPort();
        using var commands = new SocketCommandInterface(port);
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(commands, "_api").SetValue(commands, api);
        await commands.StartAsync();
        using var client = await ConnectAndSyncAsync(port);
        var stream = client.GetStream();

        RaiseAuthenticationLost(commands, api, EResult.LoggedInElsewhere);
        var logOff = await ReadAuthStateAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("awaiting-login", logOff.Data!.State);
        Assert.Null(logOff.Data.ErrorCode);

        await EndSessionAsync(commands, erase: false, onlyLogin: false);
        var loginRequired = await ReadAuthStateAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("Login required", loginRequired.Data!.Message);
        Assert.Null(loginRequired.Data.ErrorCode);
    }

    [Theory]
    [InlineData(EResult.TryAnotherCM)]
    [InlineData(EResult.ServiceUnavailable)]
    [InlineData(EResult.NoConnection)]
    [InlineData(EResult.Timeout)]
    [InlineData(EResult.ConnectFailed)]
    [InlineData(EResult.RemoteDisconnect)]
    public async Task LogOffThatMeansTheConnectionWentAway_CarriesTheDropCode(EResult result)
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(commands, "_api").SetValue(commands, api);
        RaiseAuthenticationLost(commands, api, result);

        var status = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);

        Assert.Equal("auth-lost", status.ErrorCode);
    }

    [Fact]
    public void TimeoutsThatNeedAPerson_AreNotPlainTimeoutExceptions()
    {
        var credentialWait = typeof(SocketAuthProvider)
            .GetMethod("RequestSecureCredentialAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var accessToken = typeof(Steam3Session)
            .GetMethod("GetAccessTokenAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;

        Assert.Equal(0, CountConstructions(credentialWait, typeof(TimeoutException)));
        Assert.Equal(1, CountConstructions(credentialWait, typeof(System.Security.Authentication.AuthenticationException)));
        Assert.Equal(0, CountConstructions(accessToken, typeof(TimeoutException)));
        Assert.Equal(2, CountConstructions(accessToken, typeof(System.Security.Authentication.AuthenticationException)));
    }

    // Counts `new <exceptionType>(...)` in an async method by scanning its state machine's IL, because the
    // five-minute and three-minute waits that throw these cannot be reached in a test.
    private static int CountConstructions(MethodInfo asyncMethod, Type exceptionType)
    {
        var stateMachine = asyncMethod.GetCustomAttribute<System.Runtime.CompilerServices.AsyncStateMachineAttribute>()!.StateMachineType;
        var moveNext = stateMachine.GetMethod("MoveNext", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;
        var il = moveNext.GetMethodBody()!.GetILAsByteArray()!;
        var count = 0;
        for (var index = 0; index + 4 < il.Length; index++)
        {
            if (il[index] != System.Reflection.Emit.OpCodes.Newobj.Value) continue;
            try
            {
                var constructor = moveNext.Module.ResolveMethod(BitConverter.ToInt32(il, index + 1));
                if (constructor?.DeclaringType == exceptionType) count++;
            }
            catch (Exception ex) when (ex is ArgumentException or BadImageFormatException)
            {
                // Operand bytes of another instruction that happen to equal the opcode.
            }
        }
        return count;
    }

    [Fact]
    public async Task StatusReply_CarriesTheDropCodeOnlyAfterADrop()
    {
        using var droppedCommands = new SocketCommandInterface(GetFreeTcpPort());
        using var droppedApi = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(droppedCommands, "_api").SetValue(droppedCommands, droppedApi);
        RaiseAuthenticationLost(droppedCommands, droppedApi, null);

        var dropped = Assert.IsType<StatusData>((await InvokeAsync(droppedCommands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Equal("auth-lost", dropped.ErrorCode);

        using var loggedOffCommands = new SocketCommandInterface(GetFreeTcpPort());
        using var loggedOffApi = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(loggedOffCommands, "_api").SetValue(loggedOffCommands, loggedOffApi);
        RaiseAuthenticationLost(loggedOffCommands, loggedOffApi, EResult.LoggedInElsewhere);

        var loggedOff = Assert.IsType<StatusData>((await InvokeAsync(loggedOffCommands,
            new CommandRequest { Id = "status-2", Type = "status" })).Data);
        Assert.Null(loggedOff.ErrorCode);
    }

    [Fact]
    public async Task CancelingASignInWithNoPromptOpen_ReportsTheDropCode()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        PrivateField(commands, "_isLoggingIn").SetValue(commands, true);

        await EndSessionAsync(commands, erase: false, onlyLogin: true);

        var status = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Equal("auth-lost", status.ErrorCode);
    }

    [Fact]
    public async Task CancelingASignInAtACredentialPrompt_ClearsTheDropCode()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(commands, "_api").SetValue(commands, api);
        RaiseAuthenticationLost(commands, api, null);
        var beforeCancel = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Equal("auth-lost", beforeCancel.ErrorCode);

        PrivateField(commands, "_isLoggingIn").SetValue(commands, true);
        var socketAuth = PrivateField(commands, "_authProvider").GetValue(commands)!;
        PrivateField(socketAuth, "_currentChallengeId").SetValue(socketAuth, "challenge-1");

        await EndSessionAsync(commands, erase: false, onlyLogin: true);

        var status = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-2", Type = "status" })).Data);
        Assert.Null(status.ErrorCode);
    }

    [Fact]
    public async Task FailedCredentialSignIn_ReportsNoSignOutCodeButAConnectionFailureDoes()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        var helper = typeof(SocketCommandInterface)
            .GetMethod("SignOutCodeAfterUnfinishedSignIn", BindingFlags.Instance | BindingFlags.NonPublic)!;
        string? CodeFor(Exception failure) => (string?)helper.Invoke(commands, new object?[] { failure });
        var waitTimeout = await Assert.ThrowsAsync<TimeoutException>(() =>
            new TaskCompletionSource().Task.WaitAsync(TimeSpan.FromMilliseconds(1)));

        Assert.Null(CodeFor(new SteamKit2.Authentication.AuthenticationException("refused", EResult.InvalidPassword)));
        Assert.Null(CodeFor(new System.Security.Authentication.AuthenticationException("Invalid username/password")));
        Assert.Equal("auth-lost", CodeFor(new SteamKit2.Authentication.AuthenticationException("unavailable", EResult.ServiceUnavailable)));
        Assert.Equal("auth-lost", CodeFor(waitTimeout));
        Assert.Equal("auth-lost", CodeFor(new InvalidOperationException("The connection to Steam was lost.")));
    }

    [Fact]
    public async Task FailedSignInPushCode_DistinguishesSteamRefusalsFromTimeoutsAndDrops()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        MethodInfo signOutHelper = typeof(SocketCommandInterface)
            .GetMethod("SignOutCodeAfterUnfinishedSignIn", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var refused = new SteamKit2.Authentication.AuthenticationException("refused", EResult.InvalidPassword);

        Assert.Equal("login-failed", InvokeFailedSignInPushCode(commands, refused));
        Assert.Equal("login-failed", InvokeFailedSignInPushCode(commands, new SteamKit2.Authentication.AuthenticationException("rate limited", EResult.RateLimitExceeded)));
        Assert.Equal("auth-lost", InvokeFailedSignInPushCode(commands, new SteamKit2.Authentication.AuthenticationException("try another", EResult.TryAnotherCM)));
        Assert.Equal("auth-lost", InvokeFailedSignInPushCode(commands, new SteamKit2.Authentication.AuthenticationException("unavailable", EResult.ServiceUnavailable)));
        Assert.Null(InvokeFailedSignInPushCode(commands, new System.Security.Authentication.AuthenticationException("Authentication session expired.")));
        Assert.Null(InvokeFailedSignInPushCode(commands, new System.Security.Authentication.AuthenticationException("Timeout waiting for 2fa credential")));
        Assert.Equal("auth-lost", InvokeFailedSignInPushCode(commands, new SteamConnectionException(SteamFailure.AuthLost)));

        string? storedCode = (string?)signOutHelper.Invoke(commands, new object?[] { refused });
        PrivateField(commands, "_signOutCode").SetValue(commands, storedCode);
        StatusData status = Assert.IsType<StatusData>((await InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Null(status.ErrorCode);
    }

    [Theory]
    [InlineData(EResult.RateLimitExceeded, "login-failed")]
    [InlineData(EResult.TryAnotherCM, "auth-lost")]
    public async Task RefusedLogonResult_ThrowsTypedResultAndMapsPushCode(EResult logonResult, string expectedPushCode)
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"));

        Exception? failure = await RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, logonResult);

        SteamKit2.Authentication.AuthenticationException refused = Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure);
        Assert.Equal(logonResult, refused.Result);
        Assert.Equal(expectedPushCode, InvokeFailedSignInPushCode(commands, refused));
        var store = (SteamPrefill.Settings.UserAccountStore)PrivateField(session, "_userAccountStore").GetValue(session)!;
        Assert.True(store.AccessTokenIsValid(), $"{logonResult} says nothing about the saved login, but it was erased");
    }

    // Steam answers too many tries with one of two results, to the password or to the log-on after it. The refusal ends a
    // sign-in that waits at its first question, so nothing here connects to Steam.
    [Theory(Timeout = 60_000)]
    [InlineData(EResult.RateLimitExceeded, false, "too-many-attempts")]
    [InlineData(EResult.AccountLoginDeniedThrottle, false, "too-many-attempts")]
    [InlineData(EResult.RateLimitExceeded, true, "too-many-attempts")]
    [InlineData(EResult.AccountLoginDeniedThrottle, true, "too-many-attempts")]
    [InlineData(EResult.InvalidPassword, false, null)]
    public async Task RefusedSignIn_NamesTooManyAttemptsAsTheReason(EResult result, bool atLogon, string? reasonCode)
    {
        Exception? refusal = new SteamKit2.Authentication.AuthenticationException("refused", result);
        if (atLogon)
        {
            using var session = new Steam3Session(new TestConsole(), new StaticAuthProvider("test", "test"));
            refusal = await RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: false, result);
            Assert.Equal(result, Assert.IsType<SteamKit2.Authentication.AuthenticationException>(refusal).Result);
        }

        JsonElement push = await SavedLoginFileTests.ReadSignInPushAsync(async commands =>
        {
            await SignInReasonInStatusTests.LogInAsync(commands);
            await SignInReasonInStatusTests.FailTheQuestionAsync(
                (SocketAuthProvider)PrivateField(commands, "_authProvider").GetValue(commands)!, refusal!);
            await SignInReasonInStatusTests.SignInEndsAsync(commands);
        });

        Assert.Equal(("awaiting-login", "Steam sign-in did not complete. Sign in again.", "login-failed", reasonCode),
            (SavedLoginFileTests.Text(push, "state"), SavedLoginFileTests.Text(push, "message"),
                SavedLoginFileTests.Text(push, "errorCode"), SavedLoginFileTests.Text(push, "reasonCode")));
        Assert.Equal(reasonCode is not null, push.TryGetProperty("reasonCode", out _));
    }

    [Fact]
    public async Task FiveRefusedLogons_ThrowRefusalAndPushLoginFailed()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var session = new Steam3Session(ConsoleWithCodes(5), new StaticAuthProvider("test", "test"));

        Exception? failure = await RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: true,
            EResult.AccountLoginDeniedNeedTwoFactor, EResult.TwoFactorCodeMismatch, EResult.TwoFactorCodeMismatch,
            EResult.TwoFactorCodeMismatch, EResult.TwoFactorCodeMismatch);

        SteamKit2.Authentication.AuthenticationException refused = Assert.IsType<SteamKit2.Authentication.AuthenticationException>(failure);
        Assert.Equal(EResult.TwoFactorCodeMismatch, refused.Result);
        Assert.Equal("login-failed", InvokeFailedSignInPushCode(commands, refused));
    }

    // Steam closes the connection after each refused code, and the good log-on after them is still kept.
    [Fact]
    public async Task FifthLogonThatSucceeds_SignsIn()
    {
        using var session = new Steam3Session(ConsoleWithCodes(4), new StaticAuthProvider("test", "test"));

        Exception? failure = await RunLoginWithLogonResultsAsync(session, disconnectAfterRefusal: true,
            EResult.AccountLoginDeniedNeedTwoFactor, EResult.TwoFactorCodeMismatch, EResult.TwoFactorCodeMismatch,
            EResult.TwoFactorCodeMismatch, EResult.OK);

        Assert.True(failure == null && session.IsAuthenticated,
            $"the fifth log-on succeeded, but the sign-in ended with {failure?.GetType().Name}: {failure?.Message}, signed in: {session.IsAuthenticated}");
    }

    // Closing the session while LoginToSteamAsync awaits the previous connection's close ends the wait at once.
    [Fact(Timeout = 30_000)]
    public async Task DisconnectDuringReconnectWait_EndsLoginWithoutWaitingForTimeout()
    {
        using var session = new Steam3Session(ConsoleWithCodes(1), new StaticAuthProvider("test", "test"));
        var store = (SteamPrefill.Settings.UserAccountStore)PrivateField(session, "_userAccountStore").GetValue(session)!;
        store.AccessToken = StoredLoginTests.Token(30);
        var client = (SteamClient)PrivateField(session, "_steamClient").GetValue(session)!;
        AppSteamLeavesOutTests.SetConnected(client);
        FieldInfo loggedOnField = PrivateField(session, "_loggedOn");
        FieldInfo disconnectedField = PrivateField(session, "_disconnected");
        object? firstLoggedOn = loggedOnField.GetValue(session);

        Task loginTask = session.LoginToSteamAsync();
        await ConcurrentPrefillTests.WaitUntilAsync(() => !ReferenceEquals(loggedOnField.GetValue(session), firstLoggedOn));
        var disconnected = (TaskCompletionSource)disconnectedField.GetValue(session)!;
        var loggedOn = (SteamUser.LoggedOnCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOnCallback));
        typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.Result))!.SetValue(loggedOn, EResult.AccountLoginDeniedNeedTwoFactor);
        AppSteamLeavesOutTests.PostCallback(client, new JobID(0), loggedOn);
        await Task.Delay(100);

        Assert.False(disconnected.Task.IsCompleted);
        session.Disconnect();

        Exception? failure = await Record.ExceptionAsync(() => loginTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(disconnected.Task.IsCanceled, "Disconnect did not cancel the reconnect wait");
        Assert.IsAssignableFrom<OperationCanceledException>(failure);
    }

    private static TestConsole ConsoleWithCodes(int count)
    {
        var console = new TestConsole();
        for (int index = 0; index < count; index++)
        {
            console.Input.PushTextWithEnter("12345");
        }
        return console;
    }

    [Fact]
    public async Task DroppedConnectionBesideOpenPhoneApproval_ReportsAuthLost()
    {
        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        await commands.StartAsync();
        SocketAuthProvider auth = (SocketAuthProvider)PrivateField(commands, "_authProvider").GetValue(commands)!;
        using var cts = new CancellationTokenSource();
        using IDisposable registration = auth.OnPhoneApprovalCode(_ => Task.CompletedTask);
        Task phoneWait = auth.GetDeviceConfirmationAsync(cts.Token);

        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while (auth.CurrentChallengeId is null && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }
        Assert.NotNull(auth.CurrentChallengeId);

        cts.Cancel();
        registration.Dispose();
        await Record.ExceptionAsync(() => phoneWait.WaitAsync(TimeSpan.FromSeconds(5)));

        Assert.Null(auth.CurrentChallengeId);
        Assert.Equal("auth-lost", InvokeFailedSignInPushCode(commands, new SteamConnectionException(SteamFailure.AuthLost)));
    }

    internal static string? InvokeFailedSignInPushCode(SocketCommandInterface commands, Exception failure) =>
        (string?)typeof(SocketCommandInterface)
            .GetMethod("FailedSignInPushCode", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(commands, new object[] { failure });

    internal static async Task<Exception?> RunLoginWithLogonResultsAsync(Steam3Session session, bool disconnectAfterRefusal, params EResult[] results)
    {
        var store = (SteamPrefill.Settings.UserAccountStore)PrivateField(session, "_userAccountStore").GetValue(session)!;
        // A usable login stays, because a refusal is compared with the login in the file.
        if (store.GetAccessTokenExpiryUtc() is not { } expiry || expiry < DateTime.UtcNow.AddDays(2))
        {
            store.AccessToken = StoredLoginTests.Token(30);
        }
        var client = (SteamClient)PrivateField(session, "_steamClient").GetValue(session)!;
        AppSteamLeavesOutTests.SetConnected(client);
        FieldInfo loggedOnField = PrivateField(session, "_loggedOn");
        object? previousTcs = loggedOnField.GetValue(session);
        object? firstTcs = previousTcs;

        Task loginTask = session.LoginToSteamAsync();
        bool stoppedEarly = false;
        foreach (EResult result in results)
        {
            if (disconnectAfterRefusal && !ReferenceEquals(previousTcs, firstTcs))
            {
                PostDisconnected(client);
            }
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (ReferenceEquals(loggedOnField.GetValue(session), previousTcs))
            {
                if (loginTask.IsCompleted)
                {
                    stoppedEarly = true;
                    break;
                }
                if (DateTime.UtcNow >= deadline)
                {
                    throw new TimeoutException($"Login did not start attempt for {result}. Fault: {loginTask.Exception}");
                }
                await Task.Delay(10);
            }
            if (stoppedEarly)
            {
                break;
            }
            previousTcs = loggedOnField.GetValue(session);
            var loggedOn = (SteamUser.LoggedOnCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOnCallback));
            typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.Result))!.SetValue(loggedOn, result);
            AppSteamLeavesOutTests.PostCallback(client, new JobID(0), loggedOn);
        }

        if (disconnectAfterRefusal)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (!loginTask.IsCompleted && ReferenceEquals(loggedOnField.GetValue(session), previousTcs) && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }
            if (!loginTask.IsCompleted && !ReferenceEquals(loggedOnField.GetValue(session), previousTcs))
            {
                PostDisconnected(client);
            }
        }

        return await Record.ExceptionAsync(() => loginTask.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    private static void PostDisconnected(SteamClient client)
    {
        var disconnected = (SteamClient.DisconnectedCallback)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(SteamClient.DisconnectedCallback));
        AppSteamLeavesOutTests.PostCallback(client, new JobID(0), disconnected);
    }

    [Fact]
    public async Task LoginIsAcceptedAfterARequestTimedOut()
    {
        using var session = new Steam3Session(new TestConsole(), requestTimeout: TimeSpan.FromMilliseconds(1));
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var response = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var request = session.RequestAsync(() => response.Task);
        await session.RequestsUnavailable.WaitAsync(TimeSpan.FromSeconds(2));
        response.TrySetResult(1);
        await Assert.ThrowsAsync<SteamConnectionException>(() => request);

        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var api = CreateApiOverSession(session);
        PrivateField(commands, "_api").SetValue(commands, api);

        var login = await InvokeAsync(commands, new CommandRequest { Id = "login-1", Type = "login" });

        Assert.True(login.Success, login.Error);
        Assert.Equal("Login started - awaiting credentials", login.Message);
    }

    [Fact]
    public async Task LoginIsAcceptedAfterCancelingASignInDuringARequest()
    {
        using var session = new Steam3Session(new TestConsole());
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var request = session.RequestAsync(() =>
        {
            started.TrySetResult();
            return response.Task;
        });
        await started.Task.WaitAsync(TimeSpan.FromSeconds(2));

        using var commands = new SocketCommandInterface(GetFreeTcpPort());
        using var api = CreateApiOverSession(session);
        PrivateField(commands, "_api").SetValue(commands, api);
        PrivateField(commands, "_isLoggingIn").SetValue(commands, true);

        var cancel = await InvokeAsync(commands, new CommandRequest { Id = "cancel-1", Type = "cancel-login" });
        Assert.True(cancel.Success, cancel.Error);
        response.TrySetResult(1);
        await request;

        var login = await InvokeAsync(commands, new CommandRequest { Id = "login-1", Type = "login" });

        Assert.True(login.Success, login.Error);
        Assert.Equal("Login started - awaiting credentials", login.Message);
    }

    // The expiry comes only from a live Steam sign-in session, so the sign-in code is read from its IL:
    // the expiry test must read the Result that SteamKit sets, because its message text is not a contract.
    [Fact]
    public void ExpiredSteamSignIn_IsDetectedFromTheResultSteamKitSets()
    {
        var accessToken = typeof(Steam3Session)
            .GetMethod("GetAccessTokenAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var stateMachine = accessToken.GetCustomAttribute<System.Runtime.CompilerServices.AsyncStateMachineAttribute>()!.StateMachineType;
        var moveNext = stateMachine.GetMethod("MoveNext", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;
        var il = moveNext.GetMethodBody()!.GetILAsByteArray()!;
        var readsResult = false;
        for (var index = 0; index + 4 < il.Length; index++)
        {
            if (il[index] != System.Reflection.Emit.OpCodes.Callvirt.Value) continue;
            try
            {
                var called = moveNext.Module.ResolveMethod(BitConverter.ToInt32(il, index + 1));
                if (called?.DeclaringType == typeof(SteamKit2.Authentication.AuthenticationException) && called.Name == "get_Result") readsResult = true;
            }
            catch (Exception ex) when (ex is ArgumentException or BadImageFormatException)
            {
                // Operand bytes of another instruction that happen to equal the opcode.
            }
        }

        Assert.True(readsResult);
    }

    [Fact(Timeout = 30_000)]
    public async Task StopAndDisposeWithHeldPrefillAndCommand_FinishWithinLimitAsync()
    {
        int port = GetFreeTcpPort();
        var commands = new SocketCommandInterface(port);
        var prefillOperation = (OwnedOperationCoordinator)PrivateField(commands, "_prefillOperation").GetValue(commands)!;
        var socketServer = (SocketServer)PrivateField(commands, "_socketServer").GetValue(commands)!;
        var prefillStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releasePrefill = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var commandStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseCommand = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        socketServer.OnCommand = async (request, _) =>
        {
            if (request.Type == "status")
            {
                return new CommandResponse { Id = request.Id, Success = true, CompletedAt = DateTime.UtcNow };
            }

            commandStarted.TrySetResult();
            await releaseCommand.Task;
            return new CommandResponse { Id = request.Id, Success = true, CompletedAt = DateTime.UtcNow };
        };

        try
        {
            await prefillOperation.StartAsync(async _ =>
            {
                prefillStarted.TrySetResult();
                await releasePrefill.Task;
            });
            await prefillStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

            await commands.StartAsync();
            using TcpClient client = await ConnectAndSyncAsync(port);
            await WriteRequestAsync(client.GetStream(), new CommandRequest { Id = "held-1", Type = "held" });
            await commandStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Stopwatch elapsed = Stopwatch.StartNew();
            Task stopAndDispose = Task.Run(async () =>
            {
                await commands.StopAsync();
                commands.Dispose();
            });
            await stopAndDispose.WaitAsync(TimeSpan.FromSeconds(10));
            elapsed.Stop();

            Assert.True(elapsed.Elapsed >= TimeSpan.FromSeconds(5) && elapsed.Elapsed <= TimeSpan.FromSeconds(7),
                $"StopAsync and Dispose took {elapsed.Elapsed.TotalSeconds:F2}s with held work.");
        }
        finally
        {
            releasePrefill.TrySetResult();
            releaseCommand.TrySetResult();
            commands.Dispose();
        }
    }

    [Fact(Timeout = 30_000)]
    public async Task StopWhileSignedIn_PushesNoAuthStateAsync()
    {
        int port = GetFreeTcpPort();
        using var session = new Steam3Session(new TestConsole());
        PrivateField(session, "_isAuthenticated").SetValue(session, true);
        using var commands = new SocketCommandInterface(port);
        using var api = CreateApiOverSession(session);
        PrivateField(api, "_isInitialized").SetValue(api, true);
        PrivateField(commands, "_api").SetValue(commands, api);
        await commands.StartAsync();
        using TcpClient client = await ConnectAndSyncAsync(port);

        await commands.StopAsync();

        List<string?> authStates = await ReadAuthStatesUntilClosedAsync(client.GetStream());
        Assert.Empty(authStates);
    }

    [Fact(Timeout = 30_000)]
    public async Task StopWhileSigningIn_PushesNoAuthStateAsync()
    {
        using var emptyConfig = new SavedLoginOutlivesRefusedReadsTests();
        int port = GetFreeTcpPort();
        using var commands = new SocketCommandInterface(port);
        var auth = (SocketAuthProvider)PrivateField(commands, "_authProvider").GetValue(commands)!;
        await commands.StartAsync();
        using TcpClient client = await ConnectAndSyncAsync(port);
        await SignInReasonInStatusTests.LogInAsync(commands);
        await ConcurrentPrefillTests.WaitUntilAsync(() => auth.CurrentChallengeId is not null);

        await commands.StopAsync();

        List<string?> authStates = await ReadAuthStatesUntilClosedAsync(client.GetStream());
        Assert.Empty(authStates);
    }

    [Theory(Timeout = 30_000)]
    [InlineData("shutdown")]
    [InlineData("logout")]
    public async Task ShutdownAndLogout_StillPushAwaitingLoginAsync(string commandType)
    {
        using var emptyConfig = new SavedLoginOutlivesRefusedReadsTests();
        int port = GetFreeTcpPort();
        using var commands = new SocketCommandInterface(port);
        await commands.StartAsync();
        using TcpClient client = await ConnectAndSyncAsync(port);

        CommandResponse response = await InvokeAsync(commands, new CommandRequest { Id = commandType, Type = commandType });
        Assert.True(response.Success, response.Error);

        SocketEvent<AuthStateData> frame = await ReadAuthStateAsync(client.GetStream()).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("auth-state", frame.Type);
        Assert.Equal("awaiting-login", frame.Data!.State);
    }

    private static async Task<List<string?>> ReadAuthStatesUntilClosedAsync(NetworkStream stream)
    {
        var states = new List<string?>();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            byte[] frame;
            try
            {
                frame = await ReadFrameBytesAsync(stream).WaitAsync(limit.Token);
            }
            catch (Exception ex) when (ex is EndOfStreamException or IOException)
            {
                return states;
            }

            using JsonDocument document = JsonDocument.Parse(frame);
            if (SavedLoginFileTests.Text(document.RootElement, "type") == "auth-state")
            {
                JsonElement authState = document.RootElement.GetProperty("data");
                states.Add(SavedLoginFileTests.Text(authState, "state"));
            }
        }
    }

    [Fact]
    public async Task StartingASignIn_ClearsTheSignOutCode()
    {
        using var commands = new SocketCommandInterface(0);
        PrivateField(commands, "_signOutCode").SetValue(commands, "auth-lost");
        var before = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(commands,
            new CommandRequest { Id = "status-1", Type = "status" })).Data);
        Assert.Equal("auth-lost", before.ErrorCode);

        // The background sign-in waits for the sign-in before it, so it cannot fail and set a code of its own
        // before the status read below.
        var earlier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        PrivateField(commands, "_loginTask").SetValue(commands, earlier.Task);
        try
        {
            var login = await ConcurrentPrefillTests.InvokeAsync(commands, new CommandRequest { Id = "login-1", Type = "login" });
            Assert.True(login.Success, login.Error);

            var during = Assert.IsType<StatusData>((await ConcurrentPrefillTests.InvokeAsync(commands,
                new CommandRequest { Id = "status-2", Type = "status" })).Data);
            Assert.Null(during.ErrorCode);
        }
        finally { earlier.TrySetCanceled(); }
    }

    internal static SteamPrefillApi CreateApiOverSession(Steam3Session session)
    {
        var api = new SteamPrefillApi(new StaticAuthProvider("test", "test"));
        PrivateField(api, "_steamManager").SetValue(api, new SteamManager(new TestConsole(), new DownloadArguments(), session));
        return api;
    }

    internal static FieldInfo PrivateField(object target, string name) =>
        target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!;

    internal static void RaiseAuthenticationLost(SocketCommandInterface commands, SteamPrefillApi api, EResult? result)
    {
        var generation = (long)PrivateField(commands, "_loginGeneration").GetValue(commands)!;
        typeof(SocketCommandInterface)
            .GetMethod("HandleAuthenticationLost", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(commands, new object?[] { api, generation, result });
    }

    private static Task EndSessionAsync(SocketCommandInterface commands, bool erase, bool onlyLogin) =>
        (Task)typeof(SocketCommandInterface)
            .GetMethod("EndSessionAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(commands, new object[] { erase, onlyLogin })!;

    // The reply proves the server registered this client, so a push sent afterward reaches it.
    private static async Task<TcpClient> ConnectAndSyncAsync(int port)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var stream = client.GetStream();
        await AuthenticateIfRequiredAsync(stream);
        await WriteRequestAsync(stream, new CommandRequest { Id = "sync-1", Type = "status" });
        var reply = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(reply.Success);
        Assert.Equal("sync-1", reply.Id);
        return client;
    }

    private static Task<CommandResponse> InvokeAsync(SocketCommandInterface commands, CommandRequest request) =>
        (Task<CommandResponse>)typeof(SocketCommandInterface)
            .GetMethod("HandleCommandAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(commands, new object[] { request, CancellationToken.None })!;

    private static int GetFreeTcpPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    internal static DepotInfo CreateUncachedDepot()
    {
        DepotInfo depot;
        do
        {
            var depotId = unchecked((uint)Random.Shared.NextInt64(1, uint.MaxValue));
            var manifestId = unchecked((ulong)Random.Shared.NextInt64(1, long.MaxValue));
            depot = new DepotInfo(new KeyValue("0"), depotId)
            {
                DepotId = depotId,
                ManifestId = manifestId
            };
        }
        while (File.Exists(depot.ManifestFileName));

        return depot;
    }

    private static DepotInfo CreateCachedDepot()
    {
        var depot = CreateUncachedDepot();
        // An empty manifest is all the cached path needs, these tests only care that the load succeeds
        File.WriteAllBytes(depot.ManifestFileName, Array.Empty<byte>());
        return depot;
    }

    // A cacheable server as Steam would list it.  SteamKit only sets these from Steam's own reply, so the
    // setters are internal.
    // A stand-in cache on loopback that answers every chunk request with whatever status the test picks for it,
    // so a test can make a source fail everything, or fail one wave and then recover. Requests are counted as
    // they are accepted, which is serialized, so "the first four" is exact no matter how the client interleaves.
    private sealed class CacheListener : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stopped = new CancellationTokenSource();
        private int _served;

        public CacheListener(Func<int, HttpStatusCode> statusForRequest)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Address = $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
            _ = Task.Run(() => AcceptAsync(statusForRequest));
        }

        public string Address { get; }

        public int Served => Volatile.Read(ref _served);

        private async Task AcceptAsync(Func<int, HttpStatusCode> statusForRequest)
        {
            while (!_stopped.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_stopped.Token);
                }
                catch (Exception)
                {
                    return;
                }

                var status = statusForRequest(Interlocked.Increment(ref _served) - 1);
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        using var stream = client.GetStream();
                        await stream.ReadAsync(new byte[4096]);
                        var body = status == HttpStatusCode.OK ? "chunk" : "";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 {(int)status} {status}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
                    }
                });
            }
        }

        public void Dispose()
        {
            _stopped.Cancel();
            _listener.Stop();
            _stopped.Dispose();
        }
    }

    internal static Server CreateCdnServer(string host)
    {
        var server = new Server();
        typeof(Server).GetProperty(nameof(Server.Host))!.SetValue(server, host);
        typeof(Server).GetProperty(nameof(Server.Type))!.SetValue(server, "CDN");
        typeof(Server).GetProperty(nameof(Server.AllowedAppIds))!.SetValue(server, Array.Empty<uint>());
        return server;
    }

    internal static async Task WriteRequestAsync(NetworkStream stream, CommandRequest request)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(request, DaemonSerializationContext.Default.CommandRequest);
        var prefix = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, payload.Length);
        await stream.WriteAsync(prefix);
        await stream.WriteAsync(payload);
    }

    private static async Task AuthenticateIfRequiredAsync(NetworkStream stream)
    {
        var secret = Environment.GetEnvironmentVariable("PREFILL_SOCKET_SECRET");
        if (string.IsNullOrEmpty(secret))
        {
            return;
        }

        await WriteRequestAsync(stream, new CommandRequest
        {
            Id = "auth-1",
            Type = "auth",
            Parameters = new Dictionary<string, string> { ["secret"] = secret }
        });
        var response = await ReadResponseAsync(stream).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(response.Success);
        Assert.Equal("auth-1", response.Id);
    }

    private static async Task<CommandResponse> ReadResponseAsync(NetworkStream stream)
    {
        return JsonSerializer.Deserialize(await ReadFrameBytesAsync(stream), DaemonSerializationContext.Default.CommandResponse)
            ?? throw new InvalidOperationException("The daemon returned an empty response.");
    }

    private static async Task<SocketEvent<AuthStateData>> ReadAuthStateAsync(NetworkStream stream)
    {
        return JsonSerializer.Deserialize(await ReadFrameBytesAsync(stream), DaemonSerializationContext.Default.SocketEventAuthStateData)
            ?? throw new InvalidOperationException("The daemon sent an empty event.");
    }

    internal static async Task<byte[]> ReadFrameBytesAsync(NetworkStream stream)
    {
        var prefix = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(prefix);
        var length = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        var frame = new byte[length];
        await stream.ReadExactlyAsync(frame);
        return frame;
    }

    private sealed class BlockingHttpHandler : HttpMessageHandler
    {
        private readonly TaskCompletionSource _requestStarted;

        public BlockingHttpHandler(TaskCompletionSource requestStarted)
        {
            _requestStarted = requestStarted;
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            _requestStarted.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
