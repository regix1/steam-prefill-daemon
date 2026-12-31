using System.Security.Cryptography;
using SteamPrefill.Settings;
using Xunit;
using static SteamPrefill.Test.SavedLoginOutlivesRefusedReadsTests;

namespace SteamPrefill.Test;

/// <summary>
/// The key file is broken, and another container uses it at the moment this one wants to replace it. The key is replaced a
/// moment later, and every container ends with the same one.
/// </summary>
[Collection("SteamAccountFile")]
public sealed class BrokenKeyFileTests : IDisposable
{
    private static readonly string KeyPath = TokenStorageEncryption.KeyFilePath;
    private static readonly string[] BrokenKeys = ["", "not a key", System.Convert.ToBase64String(new byte[16])];

    // Holds the real Config folder aside until it is disposed.
    private readonly SavedLoginOutlivesRefusedReadsTests _emptyConfig = new();
    private readonly Func<string, FileMode, FileStream> _open = TokenStorageEncryption.OpenKeyFile;
    private int _tries;

    public void Dispose()
    {
        TokenStorageEncryption.OpenKeyFile = _open;
        _emptyConfig.Dispose();
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(1, false)]
    [InlineData(3, true)]
    [InlineData(3, false)]
    public void AKeyThatCannotBeReplacedAtFirstIsReplacedLater(int refusedTries, bool inUse)
    {
        foreach (string broken in BrokenKeys)
        {
            File.WriteAllText(KeyPath, broken);
            Refuse(refusedTries, inUse);

            string? encrypted = null;
            Exception? failure = Record.Exception(() => encrypted = TokenStorageEncryption.Encrypt("a login"));

            Assert.True(failure is null, $"the broken key '{broken}' was not replaced: {failure?.Message}");
            Assert.True(_tries > refusedTries, $"the key was opened {_tries} times");
            Assert.Equal("a login", TokenStorageEncryption.Decrypt(encrypted!));
            Assert.Equal(32, System.Convert.FromBase64String(File.ReadAllText(KeyPath)).Length);
        }
    }

    [Fact]
    public void ALoginWithABrokenKeyIsSaved()
    {
        string token = StoredLoginTests.Token(30);
        File.WriteAllText(KeyPath, BrokenKeys[0]);
        UserAccountStore account = Load();
        Refuse(1, inUse: true);

        Exception? failure = Record.Exception(() => account.SetCredentialsFromToken("new-user", token));

        Assert.True(failure is null, $"the login was not saved: {failure?.Message}");
        Assert.True(File.Exists(AppConfig.AccountSettingsStorePath), "the login is not in the file");
        UserAccountStore saved = Load();
        Assert.Equal(("new-user", token), (saved.CurrentUsername, saved.AccessToken));
    }

    // Each thread stands for a container, and the first try of each one meets the other. None of them may end with a key
    // that the others do not have.
    [Fact]
    public void ContainersThatReplaceTheKeyAtOnceShareOneKey()
    {
        const int Containers = 2;
        var wrong = new List<string>();
        for (int repeat = 0; repeat < 30; repeat++)
        {
            File.WriteAllText(KeyPath, BrokenKeys[repeat % BrokenKeys.Length]);
            var met = new HashSet<int>();
            TokenStorageEncryption.OpenKeyFile = (path, mode) =>
            {
                lock (met)
                {
                    if (met.Add(Environment.CurrentManagedThreadId)) { throw new IOException("The file is used by another process."); }
                }
                return _open(path, mode);
            };
            using var together = new Barrier(Containers);
            string?[] texts = new string?[Containers];
            Exception?[] failures = new Exception?[Containers];
            Thread[] containers = Enumerable.Range(0, Containers).Select(number => new Thread(() =>
            {
                together.SignalAndWait();
                failures[number] = Record.Exception(() => texts[number] = TokenStorageEncryption.Encrypt($"login {number}"));
            })).ToArray();
            foreach (Thread container in containers) { container.Start(); }
            foreach (Thread container in containers) { container.Join(); }

            for (int number = 0; number < Containers; number++)
            {
                if (failures[number] is { } failure) { wrong.Add($"repeat {repeat}, container {number}: {failure.Message}"); }
                else if (Record.Exception(() => Assert.Equal($"login {number}", TokenStorageEncryption.Decrypt(texts[number]!))) is { } unreadable)
                {
                    wrong.Add($"repeat {repeat}: the login of container {number} cannot be read with the key in the file ({unreadable.GetType().Name})");
                }
            }
        }

        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    // Passes with the released daemon too: a file that never lets itself be written stays, and so does a good key.
    [Fact]
    public void AKeyThatCanNeverBeReplacedStaysInItsFile()
    {
        string good = System.Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        foreach (string content in BrokenKeys.Append(good))
        {
            File.WriteAllText(KeyPath, content);
            Refuse(int.MaxValue, inUse: false);

            Exception? failure = Record.Exception(() => TokenStorageEncryption.Encrypt("a login"));

            Assert.Equal(content == good, failure is null);
            Assert.Equal(content, File.ReadAllText(KeyPath));
        }
    }

    private void Refuse(int tries, bool inUse)
    {
        _tries = 0;
        TokenStorageEncryption.OpenKeyFile = (path, mode) =>
        {
            if (++_tries > tries) { return _open(path, mode); }
            // A missing file cannot be made while the broken one is there, whoever may write it.
            if (inUse || mode == FileMode.CreateNew) { throw new IOException("The file is used by another process."); }
            throw new UnauthorizedAccessException("Access to the path is denied.");
        };
    }
}
