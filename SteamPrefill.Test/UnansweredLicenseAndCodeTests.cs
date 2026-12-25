using LancachePrefill.Common;
using SteamKit2;
using SteamPrefill.Api;
using SteamPrefill.Handlers.Steam;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class UnansweredLicenseAndCodeTests
{
    private const uint FirstPackageId = 500001;
    private const uint FirstAppId = 500002;
    private const uint FirstDepotId = 500003;
    private const uint SecondPackageId = 500011;
    private const uint SecondAppId = 500012;
    private const uint SecondDepotId = 500013;

    [Fact(Timeout = 30_000)]
    public async Task UnansweredLaterLicenseList_LogsFailureAndLaterAnswerGrantsNewGame()
    {
        string? previousLogFile = FileLogger.LogFilePath;
        string logDirectory = Directory.CreateTempSubdirectory().FullName;
        string logFile = Path.Combine(logDirectory, "app.log");
        FileLogger.LogFilePath = logFile;
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        try
        {
            var catalog = new ConcurrentPrefillTests.PicsCatalog(session);
            catalog.AddPackage(FirstPackageId, LicenseManagerTests.CreatePackageKeyValues(FirstPackageId, FirstAppId, FirstDepotId, false, null));
            catalog.AddPackage(SecondPackageId, LicenseManagerTests.CreatePackageKeyValues(SecondPackageId, SecondAppId, SecondDepotId, false, null));
            int calls = 0;
            var list2Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
                session.LicenseManager,
                new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(requests =>
                {
                    int call = Interlocked.Increment(ref calls);
                    if (call == 2)
                    {
                        list2Started.TrySetResult();
                        return Task.FromCanceled<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new CancellationToken(true));
                    }
                    return catalog.ProductsAsync(requests);
                }));

            DateTime purchased = DateTime.UtcNow;
            SteamApps.LicenseListCallback.License firstLicense = LicenseManagerTests.CreateLicense(FirstPackageId, purchased, 0);
            SteamApps.LicenseListCallback.License secondLicense = LicenseManagerTests.CreateLicense(SecondPackageId, purchased, 0);

            LicenseManagerTests.InvokeLicenseListCallback(session, firstLicense);
            await session.WaitForLicenseCallback(TimeSpan.FromSeconds(5));
            Assert.True(session.LicenseManager.AccountHasAppAccess(FirstAppId));
            Assert.False(session.LicenseManager.AccountHasAppAccess(SecondAppId));
            // Wait for the first load's completion line so it cannot be mistaken for a failure log from the second list.
            await WaitForAppendedLogAsync(logFile, 0, TimeSpan.FromSeconds(5));

            long sizeBeforeList2 = File.Exists(logFile) ? new FileInfo(logFile).Length : 0;
            LicenseManagerTests.InvokeLicenseListCallback(session, firstLicense, secondLicense);
            await list2Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

            string list2Log = await WaitForAppendedLogAsync(logFile, sizeBeforeList2, TimeSpan.FromSeconds(2));

            LicenseManagerTests.InvokeLicenseListCallback(session, firstLicense, secondLicense);
            Exception? waitFailure = await Record.ExceptionAsync(() =>
                ConcurrentPrefillTests.WaitUntilAsync(() => session.LicenseManager.AccountHasAppAccess(SecondAppId)));

            Assert.True(waitFailure == null, $"game {SecondAppId} was still not owned after Steam answered the repeated license list: {waitFailure?.Message}");
            Assert.True(
                list2Log.Contains("Unable", StringComparison.OrdinalIgnoreCase)
                    || list2Log.Contains("fail", StringComparison.OrdinalIgnoreCase)
                    || list2Log.Contains("cancel", StringComparison.OrdinalIgnoreCase),
                $"an unanswered package request for a later license list wrote no failure log line (appended='{list2Log}')");
        }
        finally
        {
            FileLogger.LogFilePath = previousLogFile;
            Directory.Delete(logDirectory, true);
        }
    }

    public enum SecondAnswer
    {
        WithoutThePackage,
        CutOff,
        None,
        EndedBySteamKit,
        JobFailed
    }

    // The first list is asked for once, so an account with a package that Steam never describes could not sign in again
    // if that package ended the sign-in.
    [Theory(Timeout = 30_000)]
    [InlineData(SecondAnswer.WithoutThePackage)]
    [InlineData(SecondAnswer.CutOff)]
    [InlineData(SecondAnswer.None)]
    [InlineData(SecondAnswer.EndedBySteamKit)]
    [InlineData(SecondAnswer.JobFailed)]
    public async Task PackageSteamNeverDescribes_CostsOnlyItsOwnGamesAndIsNamedInOneLogLine(SecondAnswer second)
    {
        string? previousLogFile = FileLogger.LogFilePath;
        string logDirectory = Directory.CreateTempSubdirectory().FullName;
        FileLogger.LogFilePath = Path.Combine(logDirectory, "app.log");
        using Steam3Session session = LicenseManagerTests.CreateAuthenticatedSession();
        try
        {
            ConcurrentPrefillTests.PicsCatalog catalog = LicenseManagerTests.CreateCatalogWithoutTheThirdPackage(session);
            uint leftOut = LicenseManagerTests.ThreePackages[2];
            int asked = 0;
            DaemonReliabilityTests.PrivateField(session.LicenseManager, "_requestProductsAsync").SetValue(
                session.LicenseManager,
                new Func<List<SteamApps.PICSRequest>, Task<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>>(requests =>
                {
                    if (Interlocked.Increment(ref asked) == 1)
                    {
                        return catalog.ProductsAsync(requests);
                    }
                    catalog.Complete = second != SecondAnswer.CutOff;
                    return second switch
                    {
                        SecondAnswer.None => Task.FromException<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new TimeoutException()),
                        SecondAnswer.EndedBySteamKit => Task.FromCanceled<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new CancellationToken(true)),
                        SecondAnswer.JobFailed => Task.FromException<AsyncJobMultiple<SteamApps.PICSProductInfoCallback>.ResultSet>(new AsyncJobFailedException()),
                        _ => catalog.ProductsAsync(requests)
                    };
                }));

            LicenseManagerTests.InvokeLicenseListCallback(session, LicenseManagerTests.CreateThreeLicenses());
            await session.WaitForLicenseCallback(TimeSpan.FromSeconds(5));

            string[] naming = File.ReadAllLines(FileLogger.LogFilePath).Where(line => line.Contains($"{leftOut}", StringComparison.Ordinal)).ToArray();
            Assert.Equal(2, asked);
            Assert.Equal(LicenseManagerTests.ThreePackages.Take(2).Select(LicenseManagerTests.AppOf), session.LicenseManager.AllOwnedAppIds.Order());
            Assert.True(naming.Length == 1, $"{naming.Length} log lines name package {leftOut}, which Steam never described: {string.Join(" | ", naming)}");
        }
        finally
        {
            FileLogger.LogFilePath = previousLogFile;
            Directory.Delete(logDirectory, true);
        }
    }

    [Fact(Timeout = 30_000)]
    public async Task UnansweredPhoneApprovalCodeSend_LogsAndTellsOrAsksAgain()
    {
        var progress = new CallbackProgress();
        await using var server = new SocketServer(Path.Combine(Path.GetTempPath(), $"steam-phone-code-{Guid.NewGuid():N}.sock"));
        using var auth = new SocketAuthProvider(server, progress);
        var challenges = new Queue<(string Type, string Id)>();
        var logs = new List<(LogLevel Level, string Message)>();
        progress.LogReceived += (level, message) =>
        {
            lock (logs) logs.Add((level, message));
            System.Text.RegularExpressions.Match sent = PhoneApprovalCodeTests.ChallengeSent.Match(message);
            if (!sent.Success) return;
            lock (challenges) challenges.Enqueue((sent.Groups[1].Value, sent.Groups[2].Value));
        };

        int sendAttempts = 0;
        int logCountBeforeSend = 0;
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using IDisposable registration = auth.OnPhoneApprovalCode(_ =>
        {
            int attempt = Interlocked.Increment(ref sendAttempts);
            if (attempt == 1)
            {
                lock (logs) logCountBeforeSend = logs.Count;
                sendStarted.TrySetResult();
                return Task.FromCanceled(new CancellationToken(true));
            }
            return Task.CompletedTask;
        });

        Task phoneWait = auth.GetDeviceConfirmationAsync();
        try
        {
            string? phoneChallenge = await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "device-confirmation");
            Assert.True(phoneChallenge is not null, "the daemon never sent the device-confirmation challenge");
            Assert.True(auth.ReceiveCredential(PhoneApprovalCodeTests.EncryptForCurrentChallenge(phoneChallenge!, "confirm")));

            string? codeChallenge = await PhoneApprovalCodeTests.NextChallengeAsync(challenges, "2fa");
            Assert.True(codeChallenge is not null, "the daemon never asked for a code during the phone wait");

            Assert.True(auth.ReceiveCredential(PhoneApprovalCodeTests.EncryptForCurrentChallenge(codeChallenge!, "ABCDE")));
            await sendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

            bool gotWarningOrError = false;
            bool gotSecondChallenge = false;
            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
            while (!gotWarningOrError && !gotSecondChallenge && DateTime.UtcNow < deadline)
            {
                lock (logs)
                {
                    gotWarningOrError = logs.Skip(logCountBeforeSend)
                        .Any(entry => entry.Level is LogLevel.Warning or LogLevel.Error);
                }
                lock (challenges)
                {
                    gotSecondChallenge = challenges.Any(entry => entry.Type == "2fa");
                }
                if (!gotWarningOrError && !gotSecondChallenge)
                {
                    await Task.Delay(10);
                }
            }

            List<(LogLevel Level, string Message)> logsAfterSend;
            lock (logs) logsAfterSend = logs.Skip(logCountBeforeSend).ToList();

            Assert.True(
                logsAfterSend.Count > 0 && (gotWarningOrError || gotSecondChallenge),
                $"unanswered Steam Guard code send left {logsAfterSend.Count} log lines and askedAgain={gotSecondChallenge} (warningOrError={gotWarningOrError})");
        }
        finally
        {
            registration.Dispose();
            auth.CancelPendingRequest();
            await Record.ExceptionAsync(() => phoneWait.WaitAsync(TimeSpan.FromSeconds(5)));
        }
    }

    private static async Task<string> WaitForAppendedLogAsync(string logFile, long previousLength, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow.Add(timeout);
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(logFile))
            {
                using var stream = new FileStream(logFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (stream.Length > previousLength)
                {
                    stream.Seek(previousLength, SeekOrigin.Begin);
                    using var reader = new StreamReader(stream);
                    return await reader.ReadToEndAsync();
                }
            }
            await Task.Delay(10);
        }
        return string.Empty;
    }
}
