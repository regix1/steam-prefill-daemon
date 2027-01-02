using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;

#nullable enable annotations

namespace SteamPrefill.Settings
{
    /// <summary>
    /// Keeps track of the auth tokens (JWT) returned by Steam, that allow for subsequent logins without passwords.
    /// </summary>
    [ProtoContract(SkipConstructor = true)]
    public sealed class UserAccountStore
    {
        [ProtoMember(3)]
        public string CurrentUsername { get; set; }

        /// <summary>
        /// Used to identify separate instances of Steam/SteamPrefill on the Steam network.
        /// As long as these don't collide, multiple instances can be logged in without logging each other out.
        /// </summary>
        [ProtoMember(4)]
        public uint? SessionId { get; private set; }

        /// <summary>
        /// Steam has switched over to using JWT tokens for authorization.
        /// </summary>
        [ProtoMember(5)]
        public string AccessToken { get; set; }

        /// <summary>
        /// Optional auth provider for API/daemon mode (bypasses console prompts)
        /// </summary>
        [ProtoIgnore]
        public ISteamAuthProvider? AuthProvider { get; set; }

        [ProtoIgnore]
        public Action<Action>? CommitCredentials { get; set; }

        /// <summary>The reason code of a login that is only in memory, because it could not be saved.</summary>
        internal const string LoginNotSavedCode = "login-not-saved";

        /// <summary>The same, while the file still holds an earlier login that can return after a restart.</summary>
        internal const string EarlierLoginKeptCode = "earlier-login-kept";

        /// <summary>How long a save waits for another process that holds the lock file. Only a test sets it.</summary>
        internal static TimeSpan LoginFileLockWait { get; set; } = TimeSpan.FromSeconds(2);

        /// <summary>How long the daemon waits before each further try to save a login that is only in memory; the last one repeats.</summary>
        internal static readonly IReadOnlyList<TimeSpan> SaveRetryDelays =
        [
            TimeSpan.FromSeconds(5),
            TimeSpan.FromSeconds(10),
            TimeSpan.FromSeconds(20),
            TimeSpan.FromSeconds(40),
            TimeSpan.FromMinutes(1)
        ];

        // The one login the process keeps because the file could not take it: what the file held then (see ReadStore)
        // and the account name in it, the login as the text for the file, and why it was not saved.  Without a login it
        // says that Steam refused the one the file still holds.  The daemon reads and changes it under its lifecycle lock.
        private static (string? Held, string? Username, string? Login, string? SaveFailure)? _loginInMemory;

        // What the file held when this account was loaded, and the account name in it.
        private (string? Held, string? Username) _lastRead;

        /// <summary>Why the login of this process is only in memory, or null when it is saved or there is none.</summary>
        internal static string? LoginSaveFailure => _loginInMemory?.SaveFailure;

        [SuppressMessage("Security", "CA5394:Random is an insecure RNG", Justification = "Security doesn't matter here, as all that is needed is a unique id.")]
        private UserAccountStore()
        {
            var random = new Random();
            SessionId = (uint)random.Next(0, 16384);
        }

        /// <summary>
        /// Gets the saved username while its login can still be used.  Otherwise asks for one, because the person may
        /// sign in with a different account.
        ///
        /// Will timeout after 30 seconds of no user activity.
        /// </summary>
        public async Task<string> GetUsernameAsync(IAnsiConsole ansiConsole, CancellationToken cancellationToken = default)
        {
            if (!string.IsNullOrEmpty(CurrentUsername) && AccessTokenIsValid())
            {
                return CurrentUsername;
            }

            // Use auth provider if available (API/daemon mode)
            if (AuthProvider != null)
            {
                CurrentUsername = await AuthProvider.GetUsernameAsync(cancellationToken);
                return CurrentUsername;
            }

            CurrentUsername = await PromptForUsernameAsync(ansiConsole).WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
            return CurrentUsername;
        }

        /// <summary>
        /// Gets password using auth provider if available, otherwise uses console prompt
        /// </summary>
        public async Task<string> GetPasswordAsync(IAnsiConsole ansiConsole, CancellationToken cancellationToken = default)
        {
            // Use auth provider if available (API/daemon mode)
            if (AuthProvider != null)
            {
                return await AuthProvider.GetPasswordAsync(cancellationToken);
            }

            // Fall back to console prompt
            return await ansiConsole.ReadPasswordAsync();
        }

        public bool AccessTokenIsValid()
        {
            if (string.IsNullOrEmpty(AccessToken))
            {
                return false;
            }

            var parsedToken = new JwtSecurityToken(AccessToken);

            // Tokens seem to be valid for ~6 months.  We're going to add a bit of "buffer" (1 day) to make sure that new tokens are request prior to expiration
            var tokenHasExpired = DateTimeOffset.Now.DateTime.AddDays(1) < parsedToken.ValidTo;
            return tokenHasExpired;
        }

        /// <summary>
        /// Gets the UTC expiry (<c>ValidTo</c>) of the current refresh-token JWT, or null if no token is stored
        /// or it cannot be parsed.  Reuses the same JWT read as <see cref="AccessTokenIsValid"/>; no new crypto.
        /// </summary>
        public DateTime? GetAccessTokenExpiryUtc()
        {
            if (string.IsNullOrEmpty(AccessToken))
            {
                return null;
            }

            try
            {
                var parsedToken = new JwtSecurityToken(AccessToken);
                return DateTime.SpecifyKind(parsedToken.ValidTo, DateTimeKind.Utc);
            }
            catch
            {
                return null;
            }
        }

        private async Task<string> PromptForUsernameAsync(IAnsiConsole ansiConsole)
        {
            return await Task.Run(() =>
            {
                ansiConsole.MarkupLine($"A {Cyan("Steam")} account is required in order to prefill apps!");

                var prompt = new TextPrompt<string>($"Please enter your {Cyan("Steam account name")} : ")
                {
                    PromptStyle = new Style(SpectreColors.MediumPurple1)
                };
                return ansiConsole.Prompt(prompt);
            });
        }

        /// <summary>
        /// Sets credentials from a refresh token (for auto-login)
        /// </summary>
        public void SetCredentialsFromToken(string username, string refreshToken)
        {
            CurrentUsername = username;
            AccessToken = refreshToken;
            Save();
        }

        #region Serialization

        [SuppressMessage("Security", "CA5394:Random is an insecure RNG", Justification = "Security doesn't matter here, as all that is needed is a unique id.")]
        public static UserAccountStore LoadFromFile(Action<Action>? commitCredentials = null)
        {
            if (commitCredentials == null) return ReadAccount(null);
            UserAccountStore account = null;
            commitCredentials(() => account = ReadAccount(commitCredentials));
            return account;
        }

        [SuppressMessage("Security", "CA5394", Justification = "Session identifiers need uniqueness, not secrecy.")]
        private static UserAccountStore ReadAccount(Action<Action>? commitCredentials)
        {
            (string? Held, UserAccountStore? Login, string? Content) store;
            string? username;
            try
            {
                store = ReadStore();
                username = store.Login?.CurrentUsername;
            }
            catch (LoginFileUnreadableException) when (_loginInMemory is { Login: not null })
            {
                // Only a missing file means that no login is saved. A refused read is thrown, because an empty account
                // would be saved over the login that could not be read. A login in memory counts without the file.
                store = (_loginInMemory.Value.Held, null, null);
                username = _loginInMemory.Value.Username;
            }

            UserAccountStore userAccountStore;
            if (_loginInMemory is { Login: { } unsaved })
            {
                userAccountStore = ReadLogin(System.Convert.FromBase64String(unsaved));
            }
            else if (store.Login == null)
            {
                if (store.Content != null) ReportDamagedFile(store.Content, commitCredentials == null);
                userAccountStore = new UserAccountStore();
            }
            else
            {
                userAccountStore = store.Login;
                bool needsMigration = !TokenStorageEncryption.IsEncrypted(store.Content);

                // Ensure SessionId is set - protobuf skips constructor so old files may not have it
                // This prevents LoginID collisions with lancache-manager depot mapping (which uses 16384-65535)
                if (userAccountStore.SessionId == null)
                {
                    var random = new Random();
                    userAccountStore.SessionId = (uint)random.Next(0, 16384);
                    needsMigration = true;
                }

                if (_loginInMemory is { } refused && StillHolds(store, refused.Held))
                {
                    // Steam refused this login, and the file could not be changed. It stays as it is.
                    userAccountStore.AccessToken = null;
                }
                else if (needsMigration)
                {
                    AnsiConsole.MarkupLine("Migrating account credentials to encrypted storage...");
                    try
                    {
                        using FileStream lockFile = LockLoginFile(wait: true);
                        OwnerOnlyFile.Replace(AppConfig.AccountSettingsStorePath, TokenStorageEncryption.Encrypt(userAccountStore.ToText()),
                            () => ReadStore().Content == store.Content);
                    }
                    catch (Exception ex)
                    {
                        AnsiConsole.MarkupLine($"Warning - failed to save migrated account credentials : {ex.Message.EscapeMarkup()}");
                    }
                }
            }

            userAccountStore.CommitCredentials = commitCredentials;
            userAccountStore._lastRead = (store.Held, username);
            return userAccountStore;
        }

        /// <summary>
        /// Reads the login file and changes nothing. Held is the refresh token of its login, an empty text for a login
        /// without one, the text of a damaged file, or null without a file. Throws
        /// <see cref="LoginFileUnreadableException"/> when the file or its key cannot be read, which says nothing about
        /// the login.
        /// </summary>
        private static (string? Held, UserAccountStore? Login, string? Content) ReadStore()
        {
            byte[] bytes;
            try
            {
                bytes = ReadSavedLogin(() => File.ReadAllBytes(AppConfig.AccountSettingsStorePath));
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return (null, null, null);
            }

            string content = System.Text.Encoding.UTF8.GetString(bytes);
            try
            {
                // Encrypted text, or the bare protobuf that was written before the file was encrypted. Decrypting also
                // reads the key file, which can be refused by itself.
                UserAccountStore login = ReadLogin(TokenStorageEncryption.IsEncrypted(content)
                    ? System.Convert.FromBase64String(ReadSavedLogin(() => TokenStorageEncryption.Decrypt(content)))
                    : bytes);
                // A write that was stopped at once leaves an empty file, which reads as an account without any value.
                if (bytes.Length > 0) return (login.AccessToken ?? "", login, content);
            }
            catch (Exception damaged) when (damaged is CryptographicException or FormatException or ProtoException or EndOfStreamException)
            {
                // The key is lost, or a stopped write cut the file off. The text is all there is to compare.
            }
            return (content, null, content);
        }

        private static UserAccountStore ReadLogin(byte[] protobuf)
        {
            using var memStream = new MemoryStream(protobuf);
            return ProtoBuf.Serializer.Deserialize<UserAccountStore>(memStream);
        }

        // Protobuf serialize -> byte[] -> Base64 string, which is what the file holds once it is encrypted
        private string ToText()
        {
            using var memStream = new MemoryStream();
            ProtoBuf.Serializer.Serialize(memStream, this);
            return System.Convert.ToBase64String(memStream.ToArray());
        }

        private static void ReportDamagedFile(string content, bool delete)
        {
            if (!TokenStorageEncryption.IsEncrypted(content))
            {
                // A stopped write left the file damaged, so it holds no login. The next save replaces it.
                AnsiConsole.MarkupLine("Stored credentials could not be read, please log in again");
                return;
            }

            // Store was encrypted under a key this container cannot reproduce
            // (pre-key-file build, or lost key file), or its text was cut off. Discard and start fresh -
            // the user must log in again once; afterwards the key travels with the volume.
            AnsiConsole.MarkupLine("Stored credentials could not be decrypted, discarded stale token store, please log in again");
            try
            {
                if (delete) File.Delete(AppConfig.AccountSettingsStorePath);
            }
            catch (Exception ex)
            {
                // Deletion is best-effort; a fresh Save() overwrites it anyway.
                AnsiConsole.MarkupLine($"Warning - failed to delete stale token store : {ex.Message.EscapeMarkup()}");
            }
        }

        /// <summary>
        /// True when the file holds what it held when <paramref name="held"/> was read. A file that was damaged then and
        /// can be read now is the same one when its text is.
        /// </summary>
        private static bool StillHolds((string? Held, UserAccountStore? Login, string? Content) store, string? held)
            => store.Held == held || (store.Content != null && store.Content == held);

        /// <summary>True when a login whose save failed earlier may still take the place of what the file holds.</summary>
        private static bool MayReplace((string? Held, UserAccountStore? Login, string? Content) store, string? held)
            => StillHolds(store, held) || (store.Content != null && store.Login == null);

        /// <summary>
        /// Opens the lock file beside the login file, which one process at a time can do, and never deletes it. With
        /// <paramref name="wait"/> it waits for another process that holds the file; every other error of the open is
        /// thrown at once. It gets no owner-only rights, because a container with another user must be able to open it.
        /// </summary>
        internal static FileStream LockLoginFile(bool wait)
        {
            const int HeldByAnotherProcess = 11; // EAGAIN, the only error of the open that ends by itself.
            string path = AppConfig.AccountSettingsStorePath + ".lock";
            Stopwatch waited = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    try
                    {
                        return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                    }
                    catch (UnauthorizedAccessException) when (File.Exists(path))
                    {
                        // Made by a container with another user. A handle that only reads holds the lock as well.
                        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
                    }
                }
                catch (IOException ex) when (wait && ex.HResult == HeldByAnotherProcess && waited.Elapsed < LoginFileLockWait)
                {
                    Thread.Sleep(20);
                }
            }
        }

        /// <summary>
        /// The lock file for a new sign-in or a log out, which go on without it: null when it cannot be had.
        /// </summary>
        internal static FileStream? TryLockLoginFile()
        {
            try
            {
                return LockLoginFile(wait: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        // Marks a refused read, so the failed sign-in can say that the saved login is there and could not be read.  A save
        // fails with the same errors and stays unmarked.
        private static T ReadSavedLogin<T>(Func<T> read)
        {
            try
            {
                return read();
            }
            catch (Exception refused) when (refused is (IOException or UnauthorizedAccessException or InvalidOperationException)
                                            and not (FileNotFoundException or DirectoryNotFoundException))
            {
                throw new LoginFileUnreadableException(refused);
            }
        }

        /// <summary>
        /// Saves this login. Steam accepted it, so one that cannot be saved stays in memory with the reason in
        /// <see cref="LoginSaveFailure"/>, and saving it again is the next try. Throws only what
        /// <see cref="CommitCredentials"/> throws for a sign-in that was replaced.
        /// </summary>
        public void Save()
        {
            if (CommitCredentials != null)
            {
                CommitCredentials(SaveAccount);
                return;
            }
            SaveAccount();
        }

        private void SaveAccount()
        {
            string login = ToText();
            if (_loginInMemory is { } unsaved && unsaved.Login == login)
            {
                SaveAgain(login, unsaved.Held, waitForLock: true);
                return;
            }

            // A new sign-in replaces the file whatever it holds.
            using FileStream? lockFile = TryLockLoginFile();
            try
            {
                OwnerOnlyFile.Replace(AppConfig.AccountSettingsStorePath, TokenStorageEncryption.Encrypt(login));
                _loginInMemory = null;
            }
            catch (Exception ex)
            {
                FileLogger.LogExceptionNoStackTrace(
                    $"The Steam login could not be saved to {AppConfig.AccountSettingsStorePath.EscapeMarkup()} and stays in memory", ex);
                KeepInMemory(login);
            }
        }

        /// <summary>
        /// Tries again to save the login that is only in memory, and returns true when this try saved it. The caller holds
        /// the daemon's lifecycle lock.
        /// </summary>
        internal static bool SaveLoginInMemory(bool waitForLock)
            => _loginInMemory is { Login: { } login } unsaved && SaveAgain(login, unsaved.Held, waitForLock);

        // Another process can have saved a login or signed out since the first try, and that counts more.
        private static bool SaveAgain(string login, string? held, bool waitForLock)
        {
            try
            {
                using FileStream lockFile = LockLoginFile(waitForLock);
                // Asked before the write too, so a login that may not be saved writes nothing each time.
                if (!MayReplace(ReadStore(), held)
                    || !OwnerOnlyFile.Replace(AppConfig.AccountSettingsStorePath, TokenStorageEncryption.Encrypt(login),
                        () => MayReplace(ReadStore(), held)))
                {
                    return false;
                }
                _loginInMemory = null;
                return true;
            }
            catch (Exception ex)
            {
                // The timer does not wait, and it would repeat the line with every try.
                if (waitForLock)
                {
                    FileLogger.LogExceptionNoStackTrace(
                        $"The Steam login could still not be saved to {AppConfig.AccountSettingsStorePath.EscapeMarkup()}", ex);
                }
                return false;
            }
        }

        private void KeepInMemory(string login)
        {
            string? held = _lastRead.Held;
            string? account = _lastRead.Username;
            bool unchanged = false;
            try
            {
                (string? Held, UserAccountStore? Login, string? Content) store = ReadStore();
                unchanged = StillHolds(store, held);
                held = store.Held;
                account = store.Login?.CurrentUsername;
                // The file holds this very login already.
                if (held == AccessToken)
                {
                    _loginInMemory = null;
                    return;
                }
                // Damaged or without a token: nothing in it can sign in.
                if (string.IsNullOrEmpty(store.Login?.AccessToken))
                {
                    _loginInMemory = (held, account, login, LoginNotSavedCode);
                    return;
                }
            }
            catch (LoginFileUnreadableException)
            {
                // Not readable now, so what was read before the sign-in is the best answer.
            }

            // LANCache Manager compares Steam names the same way, and the file holds the name as the person typed it.
            bool sameAccount = string.Equals(account, CurrentUsername, StringComparison.OrdinalIgnoreCase);
            // The login of another account must not come back after a restart.
            if (unchanged && !sameAccount && account != null)
            {
                try
                {
                    File.Delete(AppConfig.AccountSettingsStorePath);
                    held = null;
                }
                catch (Exception ex)
                {
                    FileLogger.LogExceptionNoStackTrace(
                        $"The earlier Steam login in {AppConfig.AccountSettingsStorePath.EscapeMarkup()} could not be deleted", ex);
                }
            }
            _loginInMemory = (held, account, login, string.IsNullOrEmpty(held) || sameAccount ? LoginNotSavedCode : EarlierLoginKeptCode);
        }

        /// <summary>
        /// Forgets the login of this account, because Steam refused it. The file is changed only while it holds exactly
        /// that login: another process can have saved a new one since.
        /// </summary>
        internal void EraseRefusedLogin()
        {
            if (CommitCredentials != null)
            {
                CommitCredentials(EraseToken);
                return;
            }
            EraseToken();
        }

        private void EraseToken()
        {
            string refused = AccessToken;
            AccessToken = null;
            if (_loginInMemory is { Login: { } login } unsaved
                && ReadLogin(System.Convert.FromBase64String(login)).AccessToken == refused)
            {
                // An earlier login in the file does not come back in this process either.
                _loginInMemory = (unsaved.Held, null, null, null);
                return;
            }

            try
            {
                using FileStream lockFile = LockLoginFile(wait: true);
                (string? Held, UserAccountStore? Login, string? Content) store = ReadStore();
                if (store.Login == null || store.Held != refused) return;
                store.Login.AccessToken = null;
                string? held = refused;
                try
                {
                    if (OwnerOnlyFile.Replace(AppConfig.AccountSettingsStorePath, TokenStorageEncryption.Encrypt(store.Login.ToText()),
                            () => ReadStore().Held == refused))
                    {
                        held = "";
                    }
                }
                catch (Exception ex)
                {
                    FileLogger.LogExceptionNoStackTrace(
                        $"The login that Steam refused could not be erased from {AppConfig.AccountSettingsStorePath.EscapeMarkup()}, so the file is deleted", ex);
                    if (ReadStore().Held == refused)
                    {
                        File.Delete(AppConfig.AccountSettingsStorePath);
                        held = null;
                    }
                }
                // A newer sign-in in memory waited to take the place of the login that is gone now.
                if (held != refused && _loginInMemory is { Login: not null } waiting && waiting.Held == refused)
                {
                    _loginInMemory = (held, waiting.Username, waiting.Login, LoginNotSavedCode);
                }
            }
            catch (Exception ex)
            {
                FileLogger.LogExceptionNoStackTrace(
                    $"The login that Steam refused could not be removed from {AppConfig.AccountSettingsStorePath.EscapeMarkup()}", ex);
                // A sign-in that is only in memory stays, and so does the mark of the refused login that the file holds.
                if (_loginInMemory == null || (_loginInMemory is { Login: null } && _lastRead.Held == refused))
                {
                    _loginInMemory = (refused, null, null, null);
                }
            }
        }

        /// <summary>Drops the login that is only in memory. The caller has just deleted the file for a log out.</summary>
        internal static void ForgetLoginInMemory() => _loginInMemory = null;

        #endregion
    }
}
