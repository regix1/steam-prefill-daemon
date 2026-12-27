using System.Collections.Concurrent;
using System.Diagnostics;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class StopSignalTests
{
    [Theory(Timeout = 60_000)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task StopSignal_EndsDaemonWithZeroExitCodeAsync(int signalCount)
    {
        if (System.OperatingSystem.IsWindows())
        {
            return;
        }

        string tempRoot = Directory.CreateTempSubdirectory("steam-stop-").FullName;
        string appDir = Path.Combine(tempRoot, "app");
        string socketPath = Path.Combine(tempRoot, "daemon.sock");
        CopyDirectory(AppContext.BaseDirectory, appDir, skipConfig: true);

        var startOptions = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = appDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startOptions.ArgumentList.Add(Path.Combine(appDir, "SteamPrefill.dll"));
        startOptions.Environment.Remove("PREFILL_TCP_PORT");
        startOptions.Environment.Remove("PREFILL_MAX_LIFETIME_SECONDS");
        startOptions.Environment["PREFILL_SOCKET_PATH"] = socketPath;
        startOptions.Environment["XDG_CACHE_HOME"] = tempRoot;
        startOptions.Environment["HOME"] = tempRoot;

        var stdout = new ConcurrentQueue<string>();
        var stderr = new ConcurrentQueue<string>();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var process = new Process { StartInfo = startOptions, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, args) =>
        {
            if (args.Data is null)
            {
                return;
            }

            stdout.Enqueue(args.Data);
            if (args.Data.Contains("Daemon started. Waiting for connections...", StringComparison.Ordinal))
            {
                started.TrySetResult();
            }
        };
        process.ErrorDataReceived += (_, args) =>
        {
            if (args.Data is not null)
            {
                stderr.Enqueue(args.Data);
            }
        };
        process.Exited += (_, _) =>
        {
            started.TrySetException(new InvalidOperationException("Daemon exited before starting."));
        };

        try
        {
            Assert.True(process.Start(), "Failed to start SteamPrefill daemon process.");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            string? startupFailure = null;
            try
            {
                using var startupLimit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                await started.Task.WaitAsync(startupLimit.Token);
            }
            catch (Exception ex)
            {
                startupFailure = $"Daemon did not report ready: {ex.Message}\nstdout:\n{string.Join('\n', stdout)}\nstderr:\n{string.Join('\n', stderr)}";
            }

            Assert.True(startupFailure is null, startupFailure);

            string command = signalCount == 1
                ? $"kill -TERM {process.Id}"
                : $"kill -TERM {process.Id}; kill -TERM {process.Id}";
            var killOptions = new ProcessStartInfo("/bin/sh")
            {
                UseShellExecute = false,
                RedirectStandardError = true
            };
            killOptions.ArgumentList.Add("-c");
            killOptions.ArgumentList.Add(command);

            Stopwatch stopWatch = Stopwatch.StartNew();
            using (Process killer = Process.Start(killOptions)
                ?? throw new InvalidOperationException("Failed to start /bin/sh to send SIGTERM."))
            {
                string killError = await killer.StandardError.ReadToEndAsync();
                using var killLimit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await killer.WaitForExitAsync(killLimit.Token);
                if (signalCount == 1)
                {
                    Assert.True(killer.ExitCode == 0, $"kill exited with {killer.ExitCode}: {killError}");
                }
            }

            bool exitedInTime = true;
            try
            {
                using var exitLimit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await process.WaitForExitAsync(exitLimit.Token);
            }
            catch (OperationCanceledException)
            {
                exitedInTime = false;
            }
            stopWatch.Stop();

            Assert.True(exitedInTime,
                $"Daemon did not exit within 10s after {signalCount} SIGTERM.\nstdout:\n{string.Join('\n', stdout)}\nstderr:\n{string.Join('\n', stderr)}");
            Assert.True(process.ExitCode == 0,
                $"Expected exit code 0 after {signalCount} SIGTERM, got {process.ExitCode}.\nstdout:\n{string.Join('\n', stdout)}\nstderr:\n{string.Join('\n', stderr)}");
            Assert.True(stopWatch.Elapsed <= TimeSpan.FromSeconds(10),
                $"Daemon took {stopWatch.Elapsed.TotalSeconds:F2}s to exit after {signalCount} SIGTERM.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                    using var cleanupLimit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await process.WaitForExitAsync(cleanupLimit.Token);
                }
                catch (InvalidOperationException)
                {
                    // Process exited between HasExited and Kill.
                }
            }

            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static void CopyDirectory(string sourceDir, string targetDir, bool skipConfig)
    {
        Directory.CreateDirectory(targetDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            File.Copy(file, Path.Combine(targetDir, Path.GetFileName(file)), overwrite: true);
        }

        foreach (string directory in Directory.GetDirectories(sourceDir))
        {
            string name = Path.GetFileName(directory);
            if (skipConfig && string.Equals(name, "Config", StringComparison.Ordinal))
            {
                continue;
            }

            CopyDirectory(directory, Path.Combine(targetDir, name), skipConfig: false);
        }
    }
}
