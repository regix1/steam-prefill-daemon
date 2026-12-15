using LancachePrefill.Common;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class ProgramLogFileTests
{
    [Fact]
    public async Task StartupWritesTheLogInsideTheCacheFolder()
    {
        string? previousPath = FileLogger.LogFilePath;
        string socketFolder = Directory.CreateTempSubdirectory().FullName;
        Environment.SetEnvironmentVariable("PREFILL_SOCKET_PATH", Path.Combine(socketFolder, "daemon.sock"));
        Environment.SetEnvironmentVariable("PREFILL_MAX_LIFETIME_SECONDS", "1");

        try
        {
            int exitCode = await Program.Main();

            Assert.Equal(0, exitCode);
            string logFilePath = Assert.IsType<string>(FileLogger.LogFilePath);
            Assert.StartsWith(AppConfig.TempDir + Path.DirectorySeparatorChar, logFilePath);
            Assert.Equal("app.log", Path.GetFileName(logFilePath));
        }
        finally
        {
            FileLogger.LogFilePath = previousPath;
            Environment.SetEnvironmentVariable("PREFILL_SOCKET_PATH", null);
            Environment.SetEnvironmentVariable("PREFILL_MAX_LIFETIME_SECONDS", null);
            Directory.Delete(socketFolder, true);
        }
    }
}
