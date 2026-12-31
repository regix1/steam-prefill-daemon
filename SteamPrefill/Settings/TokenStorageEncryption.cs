using System.Security.Cryptography;
using System.Text;

#nullable enable annotations

namespace SteamPrefill.Settings
{
    /// <summary>
    /// Provides AES-256-GCM encryption for token storage on disk.
    /// The encryption key is derived via HKDF from a random key file stored next to the
    /// account file on the same persistent volume, so decryption survives container
    /// recreation (unlike a key derived from machine name or a per-container secret).
    ///
    /// Stored format: "ENC:" + Base64( nonce[12] + ciphertext[N] + tag[16] )
    /// </summary>
    internal static class TokenStorageEncryption
    {
        private const string EncryptedPrefix = "ENC:";
        private const string PurposeLabel = "SteamPrefill.TokenStorage.v1";
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private const int KeySize = 32;

        /// <summary>
        /// Key material lives next to the account file (same directory, same persistent volume),
        /// so it survives container recreation unlike hostname or a per-container secret.
        /// </summary>
        internal static readonly string KeyFilePath = Path.Combine(Path.GetDirectoryName(AppConfig.AccountSettingsStorePath)!, "storage.key");

        /// <summary>Returns true when <paramref name="fileContent"/> was produced by <see cref="Encrypt"/>.</summary>
        internal static bool IsEncrypted(string fileContent) =>
            fileContent.StartsWith(EncryptedPrefix, StringComparison.Ordinal);

        /// <summary>
        /// Encrypts <paramref name="plaintext"/> and returns a string safe for file storage.
        /// </summary>
        internal static string Encrypt(string plaintext)
        {
            var key = DeriveKey();
            var nonce = new byte[NonceSize];
            RandomNumberGenerator.Fill(nonce);

            var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
            var ciphertext = new byte[plaintextBytes.Length];
            var tag = new byte[TagSize];

            using var aesGcm = new AesGcm(key, TagSize);
            aesGcm.Encrypt(nonce, plaintextBytes, ciphertext, tag);

            // Zero out key material immediately after use
            CryptographicOperations.ZeroMemory(key);

            // Layout: nonce | ciphertext | tag — all in one Base64 blob
            var blob = new byte[NonceSize + ciphertext.Length + TagSize];
            nonce.CopyTo(blob, 0);
            ciphertext.CopyTo(blob, NonceSize);
            tag.CopyTo(blob, NonceSize + ciphertext.Length);

            return EncryptedPrefix + System.Convert.ToBase64String(blob);
        }

        /// <summary>
        /// Decrypts a value previously produced by <see cref="Encrypt"/>.
        /// </summary>
        /// <exception cref="CryptographicException">Thrown when the data is tampered or the key does not match.</exception>
        internal static string Decrypt(string encryptedValue)
        {
            if (!encryptedValue.StartsWith(EncryptedPrefix, StringComparison.Ordinal))
            {
                throw new ArgumentException("Value is not in encrypted format.", nameof(encryptedValue));
            }

            var blob = System.Convert.FromBase64String(encryptedValue[EncryptedPrefix.Length..]);

            if (blob.Length < NonceSize + TagSize)
            {
                throw new CryptographicException("Encrypted blob is too short to be valid.");
            }

            var nonce = blob.AsSpan(0, NonceSize);
            var tag = blob.AsSpan(blob.Length - TagSize, TagSize);
            var ciphertext = blob.AsSpan(NonceSize, blob.Length - NonceSize - TagSize);

            var key = DeriveKey();
            var plaintext = new byte[ciphertext.Length];

            try
            {
                using var aesGcm = new AesGcm(key, TagSize);
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
                return Encoding.UTF8.GetString(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        /// <summary>
        /// Derives a 256-bit key via HKDF from the random key file so that stored tokens can be
        /// decrypted by any container that mounts the same persistent volume.
        /// </summary>
        private static byte[] DeriveKey()
        {
            var ikm = LoadOrCreateKeyFile();
            try
            {
                return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, KeySize,
                    info: Encoding.UTF8.GetBytes(PurposeLabel));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ikm);
            }
        }

        /// <summary>
        /// Reads the random key file used as HKDF input key material, creating it on first use.
        /// A corrupt (non-Base64), wrong-length, or missing key file is regenerated rather than
        /// thrown on; any account file it previously protected becomes undecryptable, which the
        /// guarded Decrypt call sites at LoadFromFile handle by discarding the stale store. A key file
        /// that exists but cannot be read is left alone, and the read error is thrown.
        /// Creation is exclusive (<see cref="FileMode.CreateNew"/>), and broken content is replaced through a
        /// handle no other process shares, so two containers racing on the same shared persistent volume can
        /// never both "win" and last-writer-wins each other's key - the loser instead reads back whatever
        /// the winner wrote, and replaces the file itself when it is still broken.
        /// </summary>
        private static byte[] LoadOrCreateKeyFile()
        {
            byte[]? existing = TryReadValidKeyFile(out bool broken);
            if (existing != null)
            {
                return existing;
            }

            var key = new byte[KeySize];
            RandomNumberGenerator.Fill(key);

            // Present-but-invalid (corrupt/wrong-length/torn write). The file is not deleted: by now it can
            // hold the key another container just wrote.
            if (broken)
            {
                byte[]? replaced = TryReplaceBrokenKeyFile(key);
                if (replaced != null)
                {
                    return replaced;
                }
            }

            // A file that was missing a moment ago and exists now is another container's new key, and stays.
            if (TryCreateKeyFileExclusive(key))
            {
                return key;
            }

            // Lost the race to another process/container sharing this volume: it holds the broken file, or its
            // file appeared between our initial read attempt and here. Defer to whatever the winner
            // wrote so every writer converges on ONE key instead of last-writer-wins. The other one may only
            // have read the broken file and written nothing, so each of a few short tries replaces a file that
            // is still broken. The wait is random, or two processes in step would refuse each other every time.
            byte[]? winner = null;
            try
            {
                for (var attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        winner = TryReadValidKeyFile(out broken);
                        if (winner == null && broken)
                        {
                            winner = TryReplaceBrokenKeyFile(key);
                        }
                        if (winner != null)
                        {
                            return winner;
                        }
                    }
                    catch (Exception ex) when (attempt < 4 && ex is (IOException or UnauthorizedAccessException))
                    {
                        // The winner may still be writing.
                    }
                    Thread.Sleep(RandomNumberGenerator.GetInt32(10, 30));
                }
            }
            finally
            {
                // Only here, because a cleared key written to the file would pass for a good one.
                if (winner != key)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }

            throw new InvalidOperationException($"Unable to read or create the token storage key file at '{KeyFilePath}'.");
        }

        /// <summary>
        /// Reads and validates the key file: must be valid Base64 decoding to exactly <see cref="KeySize"/>
        /// bytes. Returns null for "file missing", and for "corrupt Base64" or "wrong length" (e.g. a
        /// torn/partial write) with <paramref name="broken"/> set. Broken content and a refused read are
        /// tried again a few times first, because another container may still be writing the file. A read
        /// that stays refused is thrown: it says nothing about the content, and replacing that key would
        /// make the saved login undecryptable.
        /// </summary>
        private static byte[]? TryReadValidKeyFile(out bool broken)
        {
            for (int attempt = 1; ; attempt++)
            {
                broken = false;
                try
                {
                    byte[]? key = ParseKey(File.ReadAllText(KeyFilePath));
                    if (key != null)
                    {
                        return key;
                    }
                    broken = true;
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return null;
                }
                catch (Exception ex) when (attempt < 5 && ex is (IOException or UnauthorizedAccessException))
                {
                    // Tried again below.
                }

                if (attempt == 5)
                {
                    return null;
                }
                Thread.Sleep(20);
            }
        }

        /// <summary>Returns the key in <paramref name="content"/>, or null when it is broken.</summary>
        private static byte[]? ParseKey(string content)
        {
            try
            {
                byte[] key = System.Convert.FromBase64String(content.Trim());
                return key.Length == KeySize ? key : null;
            }
            catch (FormatException)
            {
                return null;
            }
        }

        /// <summary>
        /// Replaces a broken key file through one handle that no other process shares, and returns the key the
        /// file then holds: <paramref name="key"/>, or the one another container wrote since the file was read.
        /// Returns null when the file cannot be opened that way, because another container is using it, it may
        /// not be written, or a log out deleted it. A write that fails leaves broken content for the next caller.
        /// </summary>
        private static byte[]? TryReplaceBrokenKeyFile(byte[] key)
        {
            FileStream? stream = TryOpenKeyFileExclusive(FileMode.Open);
            if (stream == null)
            {
                return null;
            }

            using (stream)
            {
                using var reader = new StreamReader(stream, leaveOpen: true);
                byte[]? winner = ParseKey(reader.ReadToEnd());
                if (winner != null)
                {
                    return winner;
                }
                stream.Position = 0;
                WriteKey(stream, key);
            }

            SetRestrictivePermissions(KeyFilePath);
            return key;
        }

        private static void WriteKey(FileStream stream, byte[] key)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(System.Convert.ToBase64String(key));
            stream.Write(bytes, 0, bytes.Length);
            stream.SetLength(bytes.Length);
            stream.Flush(true);
        }

        /// <summary>
        /// Atomically creates the key file exclusively (fails if it already exists), so a partial
        /// write is never visible to another reader: either the whole file is created with its full
        /// content, or creation fails and any partially-written bytes are deleted. Returns false
        /// (without throwing) when another writer already created the file first.
        /// </summary>
        private static bool TryCreateKeyFileExclusive(byte[] key)
        {
            FileStream? stream = TryOpenKeyFileExclusive(FileMode.CreateNew);
            if (stream == null)
            {
                // Another writer already created the file first (or it appeared between our initial
                // read attempt and here) - not our file to touch; the caller reads back whatever the
                // winner wrote.
                return false;
            }

            try
            {
                using (stream)
                {
                    WriteKey(stream, key);
                }
            }
            catch
            {
                // Partial write - remove the corrupt file WE just created rather than leaving it for
                // the next reader to trip over. TryReadValidKeyFile's length/Base64 checks protect
                // every future reader even if this best-effort delete itself fails.
                try { File.Delete(KeyFilePath); } catch { /* best effort */ }
                throw;
            }

            SetRestrictivePermissions(KeyFilePath);
            return true;
        }

        // A test replaces the open to refuse it for a moment, as another container that reads the file does.
        internal static Func<string, FileMode, FileStream> OpenKeyFile { get; set; } =
            (path, mode) => new FileStream(path, mode, FileAccess.ReadWrite, FileShare.None);

        private static FileStream? TryOpenKeyFileExclusive(FileMode mode)
        {
            try
            {
                return OpenKeyFile(KeyFilePath, mode);
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException) when (mode == FileMode.Open)
            {
                // A broken file this container may read but not write.
                return null;
            }
        }

        /// <summary>
        /// Sets restrictive file permissions on Unix (equivalent to chmod 600).
        /// On Windows this is a no-op because the token data is already encrypted.
        /// </summary>
        internal static void SetRestrictivePermissions(string filePath)
        {
            if (!System.OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(filePath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
    }
}
