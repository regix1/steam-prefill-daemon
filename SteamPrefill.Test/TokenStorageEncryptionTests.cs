using System.Diagnostics;
using System.Security.Cryptography;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test
{
    /// <summary>
    /// Covers the token-storage-at-rest key derivation (<see cref="TokenStorageEncryption"/>) and the
    /// guarded decrypt in <see cref="UserAccountStore.LoadFromFile"/>. Regression coverage for the bug
    /// where a key derived from the container hostname made the persistent volume's stored login
    /// undecryptable by any successor container, hard-crashing every login attempt.
    /// </summary>
    [Collection("SteamAccountFile")]
    public sealed class TokenStorageEncryptionTests : IDisposable
    {
        private readonly string _accountFilePath;
        private readonly string _keyFilePath;
        private readonly bool _accountFileExisted;
        private readonly string? _originalAccountFileContent;
        private readonly bool _keyFileExisted;
        private readonly string? _originalKeyFileContent;

        public TokenStorageEncryptionTests()
        {
            _accountFilePath = AppConfig.AccountSettingsStorePath;
            _keyFilePath = TokenStorageEncryption.KeyFilePath;

            _accountFileExisted = File.Exists(_accountFilePath);
            _originalAccountFileContent = _accountFileExisted ? File.ReadAllText(_accountFilePath) : null;
            _keyFileExisted = File.Exists(_keyFilePath);
            _originalKeyFileContent = _keyFileExisted ? File.ReadAllText(_keyFilePath) : null;

            DeleteIfExists(_accountFilePath);
            DeleteIfExists(_keyFilePath);
        }

        public void Dispose()
        {
            DeleteIfExists(_accountFilePath);
            DeleteIfExists(_keyFilePath);

            if (_accountFileExisted && _originalAccountFileContent != null)
            {
                File.WriteAllText(_accountFilePath, _originalAccountFileContent);
            }
            if (_keyFileExisted && _originalKeyFileContent != null)
            {
                File.WriteAllText(_keyFilePath, _originalKeyFileContent);
            }
        }

        private static void DeleteIfExists(string path)
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void EncryptDecrypt_StableKeyFile_RoundTrips()
        {
            var encrypted = TokenStorageEncryption.Encrypt("hello-world");

            var decrypted = TokenStorageEncryption.Decrypt(encrypted);

            Assert.Equal("hello-world", decrypted);
            Assert.True(File.Exists(_keyFilePath));
        }

        [Fact]
        public void LoadFromFile_KeyFileReplaced_ReturnsFreshStore_DoesNotThrow_DeletesStaleFile()
        {
            // Save an account under whatever key file gets created on first use.
            var original = UserAccountStore.LoadFromFile();
            original.SetCredentialsFromToken("someuser", "some-refresh-token");
            Assert.True(File.Exists(_accountFilePath));
            Assert.True(File.Exists(_keyFilePath));

            // Simulate a new container: the volume's account file survives, but the key file
            // it was encrypted under does not (this is what a stale/mismatched key file looks like).
            var newKey = new byte[32];
            RandomNumberGenerator.Fill(newKey);
            File.WriteAllText(_keyFilePath, Convert.ToBase64String(newKey));

            var reloaded = UserAccountStore.LoadFromFile();

            Assert.Null(reloaded.CurrentUsername);
            Assert.False(File.Exists(_accountFilePath));
        }

        [Fact]
        public void EncryptDecrypt_WrongLengthKeyFile_RegeneratesValidKey()
        {
            // Simulates a torn/partial write (valid Base64, wrong length) - before the length
            // validation hardening, this would be silently accepted as short/malformed HKDF input key
            // material forever instead of being detected and regenerated.
            var shortKey = new byte[16];
            RandomNumberGenerator.Fill(shortKey);
            File.WriteAllText(_keyFilePath, Convert.ToBase64String(shortKey));

            var encrypted = TokenStorageEncryption.Encrypt("hello-world");
            var decrypted = TokenStorageEncryption.Decrypt(encrypted);

            Assert.Equal("hello-world", decrypted);
            var regenerated = Convert.FromBase64String(File.ReadAllText(_keyFilePath).Trim());
            Assert.Equal(32, regenerated.Length);
        }

        [Fact]
        public void EncryptDecrypt_BrokenKeyFileLongerThanAKey_IsCutToTheNewKey()
        {
            File.WriteAllText(_keyFilePath, new string('!', 200));

            string encrypted = TokenStorageEncryption.Encrypt("hello-world");

            Assert.Equal("hello-world", TokenStorageEncryption.Decrypt(encrypted));
            Assert.Equal(32, Convert.FromBase64String(File.ReadAllText(_keyFilePath)).Length);
        }

        [Fact]
        public async Task Encrypt_TwoSavesMeetABrokenKeyFile_EachSavedLoginDecrypts()
        {
            int saves = 0;
            for (int attempt = 0; attempt < 10; attempt++)
            {
                File.WriteAllText(_keyFilePath, "broken");
                using var start = new Barrier(2);
                string?[] saved = await Task.WhenAll(Enumerable.Range(0, 2).Select(login => Task.Factory.StartNew(() =>
                {
                    start.SignalAndWait();
                    try { return TokenStorageEncryption.Encrypt("login-" + login); }
                    // Each save can refuse the other the file; a refused save stores nothing.
                    catch (Exception ex) when (ex is IOException or InvalidOperationException) { return null; }
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));

                for (int login = 0; login < saved.Length; login++)
                {
                    if (saved[login] is not string encrypted) { continue; }
                    saves++;
                    Assert.Equal("login-" + login, TokenStorageEncryption.Decrypt(encrypted));
                }
            }
            Assert.NotEqual(0, saves);
        }

        // A process that deleted the file here could delete the key the other process is about to put in it.
        [Fact]
        public void Encrypt_BrokenKeyFileHeldByAnotherReader_IsNotDeleted()
        {
            File.WriteAllText(_keyFilePath, "broken");
            using (new FileStream(_keyFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                Assert.Throws<InvalidOperationException>(() => TokenStorageEncryption.Encrypt("hello-world"));
                Assert.Equal("broken", File.ReadAllText(_keyFilePath));
            }

            Assert.Equal("hello-world", TokenStorageEncryption.Decrypt(TokenStorageEncryption.Encrypt("hello-world")));
        }

        [Fact]
        public void Encrypt_KeyFileRefusedPastEveryRead_ThrowsAndKeepsTheKey()
        {
            string encrypted = TokenStorageEncryption.Encrypt("hello-world");
            string key = File.ReadAllText(_keyFilePath);
            using (new FileStream(_keyFilePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<IOException>(() => TokenStorageEncryption.Encrypt("another"));
            }

            Assert.Equal(key, File.ReadAllText(_keyFilePath));
            Assert.Equal("hello-world", TokenStorageEncryption.Decrypt(encrypted));
        }

        // Another container that only reads the broken file refuses the replace for that moment, and writes nothing itself.
        [Theory]
        [InlineData(1)]
        [InlineData(5)]
        public void Encrypt_BrokenKeyFileRefusedAtFirst_IsReplacedByALaterTry(int refusals)
        {
            File.WriteAllText(_keyFilePath, "broken");
            Func<string, FileMode, FileStream> open = RefuseReplaces(refusals);
            string encrypted;
            try { encrypted = TokenStorageEncryption.Encrypt("hello-world"); }
            finally { TokenStorageEncryption.OpenKeyFile = open; }

            Assert.Equal("hello-world", TokenStorageEncryption.Decrypt(encrypted));
            byte[] key = Convert.FromBase64String(File.ReadAllText(_keyFilePath));
            Assert.Equal(32, key.Length);
            // A key of zeros would decrypt its own login too.
            Assert.Contains(key, part => part != 0);
        }

        [Fact]
        public async Task Encrypt_TwoSavesRefusedTheBrokenKeyFile_EndWithOneKeyAsync()
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                File.WriteAllText(_keyFilePath, "broken");
                using var start = new Barrier(2);
                Func<string, FileMode, FileStream> open = RefuseReplaces(2);
                string[] saved;
                try
                {
                    saved = await Task.WhenAll(Enumerable.Range(0, 2).Select(login => Task.Factory.StartNew(() =>
                    {
                        start.SignalAndWait();
                        return TokenStorageEncryption.Encrypt("login-" + login);
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
                }
                finally { TokenStorageEncryption.OpenKeyFile = open; }

                Assert.Equal(["login-0", "login-1"], saved.Select(TokenStorageEncryption.Decrypt));
            }
        }

        [Fact]
        public void Encrypt_BrokenKeyFileThatIsNeverWritable_FailsWithinASecondAndKeepsTheFile()
        {
            File.WriteAllText(_keyFilePath, "broken");
            Func<string, FileMode, FileStream> open = RefuseReplaces(int.MaxValue);
            Stopwatch tried = Stopwatch.StartNew();
            try { Assert.Throws<InvalidOperationException>(() => TokenStorageEncryption.Encrypt("hello-world")); }
            finally { TokenStorageEncryption.OpenKeyFile = open; }

            Assert.True(tried.ElapsedMilliseconds < 1000, $"the save gave up after {tried.ElapsedMilliseconds} ms");
            Assert.Equal("broken", File.ReadAllText(_keyFilePath));
        }

        // Refuses the first opens of a key file that exists. Returns the open a test has to put back.
        private static Func<string, FileMode, FileStream> RefuseReplaces(int count)
        {
            Func<string, FileMode, FileStream> open = TokenStorageEncryption.OpenKeyFile;
            int asked = 0;
            TokenStorageEncryption.OpenKeyFile = (path, mode) => mode == FileMode.Open && Interlocked.Increment(ref asked) <= count
                ? throw new IOException("The key file is in use.")
                : open(path, mode);
            return open;
        }

        [Fact]
        public void LoadFromFile_UndecryptableEncryptedBlob_ReturnsFreshStore_DoesNotThrow_DeletesStaleFile()
        {
            // Legacy-poisoned store: "ENC:"-prefixed but not decryptable under any key this
            // process holds (e.g. produced by a since-deleted key file). Before the guarded
            // decrypt fix, this makes Decrypt throw CryptographicException and LoadFromFile
            // crashes instead of falling back to a fresh interactive login.
            var garbage = new byte[12 + 32 + 16];
            RandomNumberGenerator.Fill(garbage);
            File.WriteAllText(_accountFilePath, "ENC:" + Convert.ToBase64String(garbage));

            var result = UserAccountStore.LoadFromFile();

            Assert.Null(result.CurrentUsername);
            Assert.False(File.Exists(_accountFilePath));
        }

        /// <summary>
        /// SocketCommandInterface has no test seam (it owns a live SocketServer/SteamPrefillApi and can't
        /// be constructed headlessly), so this covers the underlying guarantee HandleLogoutAsync relies
        /// on: deleting the account file makes a subsequent LoadFromFile() return a fresh, credential-less
        /// store - i.e. "logout" really forgets the account rather than just tearing down the live API
        /// instance.
        /// </summary>
        [Fact]
        public void DeletingAccountFile_ThenLoadFromFile_ReturnsFreshStore_WithNoStoredCredentials()
        {
            var original = UserAccountStore.LoadFromFile();
            original.SetCredentialsFromToken("someuser", "some-refresh-token");
            Assert.True(File.Exists(_accountFilePath));

            // This is exactly what HandleLogoutAsync does on logout: best-effort delete the persisted store.
            File.Delete(_accountFilePath);

            var reloaded = UserAccountStore.LoadFromFile();

            Assert.Null(reloaded.CurrentUsername);
            Assert.False(File.Exists(_accountFilePath));
        }
    }
}
