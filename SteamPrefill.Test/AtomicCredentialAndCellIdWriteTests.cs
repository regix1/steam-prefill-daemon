using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using LancachePrefill.Common;
using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

[Collection("SteamAccountFile")]
public sealed class AtomicCredentialAndCellIdWriteTests : IDisposable
{
    private readonly string _accountPath = AppConfig.AccountSettingsStorePath;
    private readonly string _keyPath = TokenStorageEncryption.KeyFilePath;
    private readonly string _cellIdPath = AppConfig.CachedCellIdPath;
    private readonly bool _accountExisted;
    private readonly string? _originalAccount;
    private readonly bool _keyExisted;
    private readonly string? _originalKey;
    private readonly bool _cellIdExisted;
    private readonly string? _originalCellId;
    private readonly List<string> _links = new();

    public AtomicCredentialAndCellIdWriteTests()
    {
        _accountExisted = File.Exists(_accountPath);
        _originalAccount = _accountExisted ? File.ReadAllText(_accountPath) : null;
        _keyExisted = File.Exists(_keyPath);
        _originalKey = _keyExisted ? File.ReadAllText(_keyPath) : null;
        _cellIdExisted = File.Exists(_cellIdPath);
        _originalCellId = _cellIdExisted ? File.ReadAllText(_cellIdPath) : null;
    }

    public void Dispose()
    {
        foreach (string link in _links)
        {
            if (File.Exists(link))
            {
                File.Delete(link);
            }
        }
        LogoutClearsStorageKeyTests.RestoreOrDelete(_accountPath, _accountExisted, _originalAccount);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_keyPath, _keyExisted, _originalKey);
        LogoutClearsStorageKeyTests.RestoreOrDelete(_cellIdPath, _cellIdExisted, _originalCellId);
    }

    public enum SavedFile
    {
        AccountStore,
        CachedCellId
    }

    [Theory(Timeout = 30_000)]
    [InlineData(SavedFile.AccountStore)]
    [InlineData(SavedFile.CachedCellId)]
    public async Task SavingPersistedFile_ReplacesFileAtomicallyAndLeavesNoTempFile(SavedFile target)
    {
        if (target == SavedFile.AccountStore)
        {
            UserAccountStore store = UserAccountStore.LoadFromFile();
            store.CurrentUsername = "first-user";
            store.AccessToken = "token-1";
            store.Save();

            string directory = Path.GetDirectoryName(_accountPath)!;
            string oldContent = await File.ReadAllTextAsync(_accountPath);
            string linkPath = Path.Combine(directory, $"account.before-{Guid.NewGuid():N}.link");
            CreateHardLink(_accountPath, linkPath);
            HashSet<string> beforeEntries = Directory.GetFileSystemEntries(directory).ToHashSet(StringComparer.Ordinal);

            store.CurrentUsername = "second-user";
            store.AccessToken = "token-2";
            store.Save();

            string updatedContent = await File.ReadAllTextAsync(_accountPath);
            string linkAfter = await File.ReadAllTextAsync(linkPath);
            string[] leftover = Directory.GetFileSystemEntries(directory)
                .Where(entry => !beforeEntries.Contains(entry) && !string.Equals(entry, FileLogger.LogFilePath, StringComparison.Ordinal))
                .ToArray();

            Assert.NotEqual(oldContent, updatedContent);
            Assert.True(
                string.Equals(linkAfter, oldContent, StringComparison.Ordinal),
                "account.config was overwritten in place instead of replaced by rename");
            Assert.True(
                leftover.Length == 0,
                $"temporary file left behind after saving account.config: {string.Join(", ", leftover)}");
            return;
        }

        using var session = new Steam3Session(new TestConsole());
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        PostLoggedOnCellId(client, 4211);
        await WaitForFileTextAsync(_cellIdPath, "4211");

        string cellDirectory = Path.GetDirectoryName(_cellIdPath)!;
        string oldCellId = await File.ReadAllTextAsync(_cellIdPath);
        string cellLinkPath = Path.Combine(cellDirectory, $"cellId.before-{Guid.NewGuid():N}.link");
        CreateHardLink(_cellIdPath, cellLinkPath);
        HashSet<string> cellEntriesBefore = Directory.GetFileSystemEntries(cellDirectory).ToHashSet(StringComparer.Ordinal);

        PostLoggedOnCellId(client, 4212);
        await WaitForFileTextAsync(_cellIdPath, "4212");

        string updatedCellId = await File.ReadAllTextAsync(_cellIdPath);
        string cellLinkAfter = await File.ReadAllTextAsync(cellLinkPath);
        string[] cellLeftover = Directory.GetFileSystemEntries(cellDirectory)
            .Where(entry => !cellEntriesBefore.Contains(entry) && !string.Equals(entry, FileLogger.LogFilePath, StringComparison.Ordinal))
            .ToArray();

        Assert.Equal("4212", updatedCellId);
        Assert.True(
            string.Equals(cellLinkAfter, oldCellId, StringComparison.Ordinal),
            "cellId.txt was overwritten in place instead of replaced by rename");
        Assert.True(
            cellLeftover.Length == 0,
            $"temporary file left behind after saving cellId.txt: {string.Join(", ", cellLeftover)}");
    }

    [Theory(Timeout = 30_000)]
    [InlineData("not a number")]
    [InlineData("")]
    public async Task ASavedRegionThatIsNotANumberCountsAsNoneAndIsNamedOnce(string saved)
    {
        await File.WriteAllTextAsync(_cellIdPath, saved);
        var console = new TestConsole();
        console.Profile.Width = 1000;

        using var session = new Steam3Session(console);

        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        Assert.Equal(0u, client.Configuration.CellID);
        // The connect line names the region too. The canceled token ends the call right after that line.
        var connect = (Task)typeof(Steam3Session).GetMethod("ConnectToSteam", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(session, new object[] { new CancellationToken(true) })!;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect);
        Assert.Single(console.Lines, line => line.Contains(_cellIdPath, StringComparison.Ordinal));
    }

    private void CreateHardLink(string existingFile, string linkPath)
    {
        ProcessStartInfo launch = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe")
            {
                ArgumentList = { "/c", "mklink", "/H", linkPath, existingFile },
                UseShellExecute = false,
                RedirectStandardError = true
            }
            : new ProcessStartInfo("ln")
            {
                ArgumentList = { existingFile, linkPath },
                UseShellExecute = false,
                RedirectStandardError = true
            };

        using Process process = Process.Start(launch)
            ?? throw new InvalidOperationException("Could not start hard-link command.");
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"failed to create hard link '{linkPath}': {stderr}");
        Assert.True(File.Exists(linkPath), $"hard link '{linkPath}' was not created");
        _links.Add(linkPath);
    }

    internal static void PostLoggedOnCellId(SteamClient client, uint cellId, EResult result = EResult.OK)
    {
        var loggedOn = (SteamUser.LoggedOnCallback)RuntimeHelpers.GetUninitializedObject(typeof(SteamUser.LoggedOnCallback));
        typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.Result))!.SetValue(loggedOn, result);
        typeof(SteamUser.LoggedOnCallback).GetProperty(nameof(SteamUser.LoggedOnCallback.CellID))!.SetValue(loggedOn, cellId);
        AppSteamLeavesOutTests.PostCallback(client, new JobID(0), loggedOn);
    }

    private static async Task WaitForFileTextAsync(string path, string expected)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(path) && string.Equals(await File.ReadAllTextAsync(path), expected, StringComparison.Ordinal))
            {
                return;
            }
            await Task.Delay(10);
        }
        Assert.True(false, $"'{path}' did not reach expected text '{expected}' within 5 seconds");
    }
}
