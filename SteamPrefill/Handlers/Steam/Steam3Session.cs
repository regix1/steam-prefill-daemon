#nullable enable annotations

namespace SteamPrefill.Handlers.Steam
{
    public sealed class Steam3Session : IDisposable
    {
        private const int MaxLoginRetries = 5;
        private const int MaxLicenseListTries = 3;

        /// <summary>
        /// What Steam has at least to answer a code that was typed just before its question ran out. Only a test sets it.
        /// </summary>
        internal static TimeSpan CodeAnswerTime { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// CellId represents the region that the user is geographically located in, and determines which Connection Managers and CDNs
        /// will be used by SteamPrefill.
        ///
        /// Typically, Steam will automatically select the correct CellId using geolocation.
        /// However, the api endpoint used (ISteamDirectory/GetCMList) will unpredictably return non-local servers due to an issue with Valve's
        /// api not handling trailing slashes correctly.
        ///
        /// For example calling ISteamDirectory/GetCMList/v1?cellid=0 will always return the correct regional servers, however adding a trailing slash
        /// to the end of the url (ex. /v1/?) will cause Steam to return non-local servers.
        ///
        /// Upon login to the Steam network certain metadata about the session will be received, this includes the correct CellId which we will save
        /// and use for future logins.  Using the correct CellId will guarantee significantly faster login and app metadata retrieval times.
        ///
        /// See https://tpill90.github.io/steam-lancache-prefill/steam-docs/CDN-Regions/ for a list of known CDNs
        /// </summary>
        private uint CellId
        {
            get
            {
                if (AppConfig.CellIdOverride != null)
                {
                    return AppConfig.CellIdOverride.Value;
                }
                try
                {
                    if (uint.TryParse(File.ReadAllText(AppConfig.CachedCellIdPath), out uint cellId)) return cellId;
                    _ansiConsole.LogMarkupLine($"The saved region is not a number, so Steam picks one: {AppConfig.CachedCellIdPath.EscapeMarkup()}");
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Nothing is saved before the first sign-in.
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _ansiConsole.LogMarkupLine($"The saved region could not be read, so Steam picks one: {AppConfig.CachedCellIdPath.EscapeMarkup()} : {ex.Message.EscapeMarkup()}");
                }
                return 0;
            }
            set => OwnerOnlyFile.Replace(AppConfig.CachedCellIdPath, value.ToString());
        }

        #region Member fields

        // Steam services
        private readonly SteamClient _steamClient;
        public readonly SteamContent SteamContent;
        public readonly SteamApps SteamAppsApi;
        public readonly Client CdnClient;
        public Player unifiedPlayerService;
        private readonly CallbackManager _callbackManager;

        private SteamUser.LogOnDetails _logonDetails;
        internal readonly IAnsiConsole _ansiConsole;

        private readonly UserAccountStore _userAccountStore;
        // The login LANCache Manager sent for this session, unless it is the one already saved here. It is saved once
        // Steam accepted it, so a refusal leaves the container's own saved login alone.
        private readonly AutoLoginCredentials? _sentLogin;
        public readonly LicenseManager LicenseManager;
        private readonly ISteamAuthProvider? _authProvider;

        public SteamID _steamId;

        #endregion

        private readonly CancellationTokenSource _pumpCts = new();
        private readonly Task _pump;
        private readonly object _sessionLock = new();
        private readonly ConcurrentQueue<Action> _requests = new();
        private Task _account = Task.CompletedTask;
        private readonly TimeSpan _requestTimeout;
        private readonly TaskCompletionSource _requestsUnavailable = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task RequestsUnavailable => _requestsUnavailable.Task;
        private TaskCompletionSource<bool> _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource<SteamUser.LoggedOnCallback> _loggedOn = new(TaskCreationOptions.RunContinuationsAsynchronously);
        // Completed when the connection the current log-on was sent on closes.
        private TaskCompletionSource _disconnected = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _licenses = new(TaskCreationOptions.RunContinuationsAsynchronously);
        // Steam can send several license lists after logon and each one loads in the background, so
        // only the most recent list may be stored; an older load that finishes later would replace the
        // full library with a partial one.  0 means no list has arrived yet.
        private int _licenseListVersion;
        private readonly CancellationTokenSource _authLost = new();
        private readonly CancellationToken _authLostToken;
        private bool _isAuthenticated;
        private bool _logonRequested;
        private bool _disposed;
        public bool IsAuthenticated { get { lock (_sessionLock) return _isAuthenticated; } }
        public CancellationToken AuthLostToken => _authLostToken;
        internal string Username => _userAccountStore.CurrentUsername;
        internal DateTime? AuthExpiryUtc => _userAccountStore.GetAccessTokenExpiryUtc();
        internal uint? LoginId => _userAccountStore.SessionId;
        internal EResult? LogoffResult { get; private set; }
        public event Action<EResult?> AuthenticationLost;

        internal void WhileAuthenticated(Action action, CancellationToken cancellationToken)
        {
            lock (_sessionLock)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!_isAuthenticated) throw new SteamConnectionException(SteamFailure.AuthLost);
                action();
            }
        }

        private void InvalidateAuthentication(EResult? result)
        {
            bool notify;
            lock (_sessionLock)
            {
                notify = _isAuthenticated;
                _isAuthenticated = false;
                if (notify) LogoffResult = result;
            }
            if (notify) AuthenticationLost?.Invoke(result);
            if (!_disposed && (notify || _logonRequested)) _authLost.Cancel();
        }

        public Steam3Session(IAnsiConsole? ansiConsole, ISteamAuthProvider? authProvider = null, Action<Action>? commitCredentials = null, TimeSpan? requestTimeout = null, AutoLoginCredentials? sentLogin = null)
        {
            _requestTimeout = requestTimeout ?? TimeSpan.FromSeconds(45);
            _authLostToken = _authLost.Token;
            _ansiConsole = ansiConsole ?? AnsiConsole.Console;
            _authProvider = authProvider;

            try
            {
                _userAccountStore = UserAccountStore.LoadFromFile(commitCredentials);
                if (sentLogin != null)
                {
                    if (sentLogin.Username != _userAccountStore.CurrentUsername || sentLogin.RefreshToken != _userAccountStore.AccessToken)
                    {
                        _sentLogin = sentLogin;
                    }
                    _userAccountStore.CurrentUsername = sentLogin.Username;
                    _userAccountStore.AccessToken = sentLogin.RefreshToken;
                    // Nobody answers a prompt during this sign-in, so a login that ran out is refused before one opens.
                    if (!_userAccountStore.AccessTokenIsValid())
                    {
                        throw new SteamKit2.Authentication.AuthenticationException("The sent Steam login has run out.", EResult.Expired);
                    }
                }
            }
            catch
            {
                _pumpCts.Dispose();
                _authLost.Dispose();
                throw;
            }

            _steamClient = new SteamClient(SteamConfiguration.Create(e => e.WithCellID(CellId)
                                                               .WithConnectionTimeout(TimeSpan.FromSeconds(10))));

            SteamAppsApi = _steamClient.GetHandler<SteamApps>();
            SteamContent = _steamClient.GetHandler<SteamContent>();
            SteamUnifiedMessages steamUnifiedMessages = _steamClient.GetHandler<SteamUnifiedMessages>();
            unifiedPlayerService = steamUnifiedMessages.CreateService<Player>();

            _callbackManager = new CallbackManager(_steamClient);

            // This callback is triggered when SteamKit2 makes a successful connection
            _callbackManager.Subscribe<SteamClient.ConnectedCallback>(e =>
            {
                _isConnecting = false;
                _connected.TrySetResult(true);
            });
            // If a connection attempt fails in any way, SteamKit2 notifies of the failure with a "disconnect"
            _callbackManager.Subscribe<SteamClient.DisconnectedCallback>(e =>
            {
                _isConnecting = false;
                _connected.TrySetResult(false);
                InvalidateAuthentication(null);
                _loggedOn.TrySetException(new SteamConnectionException(SteamFailure.AuthLost));
                _disconnected.TrySetResult();
            });

            _callbackManager.Subscribe<SteamUser.LoggedOnCallback>(loggedOn =>
            {
                _loggedOnCallbackResult = loggedOn;
                lock (_sessionLock)
                {
                    // Steam closes the connection after a refused log-on, which is not a lost sign-in.
                    _logonRequested = loggedOn.Result == EResult.OK;
                    if (!_disposed && !_authLost.IsCancellationRequested)
                        _isAuthenticated = loggedOn.Result == EResult.OK;
                }
                try
                {
                    // A refused or dropped log-on carries no region, and 0 would replace the one saved earlier.
                    if (loggedOn.Result == EResult.OK) CellId = loggedOn.CellID;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // The region only makes the next sign-in faster. Thrown here it would end the thread that handles
                    // every answer from Steam.
                    FileLogger.LogException("Could not save the Steam region", ex);
                }
                _loggedOn.TrySetResult(loggedOn);
            });
            _callbackManager.Subscribe<SteamUser.LoggedOffCallback>(loggedOff => InvalidateAuthentication(loggedOff.Result));
            _callbackManager.Subscribe<LicenseListCallback>(LicenseListCallback);

            CdnClient = new Client(_steamClient);
            // Configuring SteamKit's HttpClient to timeout in a more reasonable time frame.  This is only used when downloading manifests
            Client.RequestTimeout = TimeSpan.FromSeconds(60);

            _userAccountStore.AuthProvider = authProvider; // Set auth provider for API/daemon mode
            _userAccountStore.CommitCredentials = commitCredentials;
            LicenseManager = new LicenseManager(SteamAppsApi, this);
            _pump = Task.Factory.StartNew(() =>
            {
                while (!_pumpCts.IsCancellationRequested)
                {
                    while (_requests.TryDequeue(out var request)) request();
                    _callbackManager.RunWaitAllCallbacks(TimeSpan.FromMilliseconds(50));
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            // Setting up optional SteamKit2 debug output.  Not enabled by default because it writes out way too much output that isn't useful outside of debugging.
            if (AppConfig.DebugLogs)
            {
                DebugLog.Enabled = true;
                DebugLog.AddListener(new SteamKitDebugListener(_ansiConsole));
            }
        }

        internal Task<T> RequestAsync<T>(Func<Task<T>> request, CancellationToken cancellationToken = default)
        {
            lock (_sessionLock)
            {
                // A read can outlive its session when the account logs out.
                if (_disposed) throw new SteamConnectionException(SteamFailure.AuthLost);
                if (_requestsUnavailable.Task.IsCompleted) throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable);
                var previous = _account;
                var result = RunRequestAsync(previous, request, cancellationToken);
                PrefillRun.Current.Value?.Track(result);
                _account = Task.WhenAll(previous, result).ContinueWith(completed => { _ = completed.Exception; },
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                return result;
            }
        }

        /// <summary>
        /// Sends a request on the account chain and limits it from when the chain sends it, so the time spent queued
        /// behind other account requests does not count against <paramref name="timeout"/>.  The limit is started
        /// inside the chain job and throws <see cref="TimeoutException"/> when it expires.  The chain itself still
        /// holds the next account job until this request ends, unless the caller cancels it.
        /// </summary>
        internal async Task<T> SendTimedAsync<T>(Func<Task<T>> request, TimeSpan timeout, CancellationToken cancellationToken)
        {
            using var limit = new CancellationTokenSource();
            Task<T> response = RequestAsync(() =>
            {
                limit.CancelAfter(timeout);
                return request();
            }, cancellationToken);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, limit.Token);
            try
            {
                return await response.WaitAsync(linked.Token);
            }
            catch (OperationCanceledException) when (limit.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException($"Steam did not answer within {timeout.TotalSeconds:0} seconds.");
            }
        }

        [SuppressMessage("AsyncUsage", "AsyncFixer05", Justification = "The first wait ends when the request is sent, the second when it is answered.")]
        private async Task<T> RunRequestAsync<T>(Task previous, Func<Task<T>> request, CancellationToken cancellationToken)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _pumpCts.Token);
            await previous.WaitAsync(linked.Token);
            linked.Token.ThrowIfCancellationRequested();
            var started = new TaskCompletionSource<Task<T>>(TaskCreationOptions.RunContinuationsAsynchronously);
            var dispatched = 0;
            using var registration = linked.Token.Register(() =>
            {
                if (Interlocked.CompareExchange(ref dispatched, 1, 0) == 0) started.TrySetCanceled(linked.Token);
            });
            _requests.Enqueue(() =>
            {
                if (_pumpCts.IsCancellationRequested || Interlocked.CompareExchange(ref dispatched, 1, 0) != 0) return;
                try
                {
                    // The method can have returned to a caller that canceled, so this uses nothing it disposes.
                    cancellationToken.ThrowIfCancellationRequested();
                    started.TrySetResult(request());
                }
                catch (Exception exception) { started.TrySetException(exception); }
            });
            // A caller that cancels gives its place to the next account job at once.  SteamKit hands a late answer to this
            // request by its job number, and nobody takes it any more, so only its error is read here.
            _ = started.Task.Unwrap().ContinueWith(late => { _ = late.Exception; },
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            // The limit counts from when the request was sent.
            Task<T> pending = await started.Task.WaitAsync(cancellationToken);
            try { return await pending.WaitAsync(_requestTimeout, cancellationToken); }
            catch (TimeoutException) when (!pending.IsCompleted)
            {
                InvalidateAuthentication(null);
                _requestsUnavailable.TrySetResult();
                try { await pending; }
                catch (Exception exception) { FileLogger.LogException("Expired Steam request finished with an error", exception); }
                throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable);
            }
        }

        public async Task LoginToSteamAsync(CancellationToken cancellationToken = default)
        {
            using var cancellation = cancellationToken.Register(() => InvalidateAuthentication(null));
            await ConfigureLoginDetailsAsync(cancellationToken);

            int retryCount = 0;
            bool logonSuccess = false;
            while (!logonSuccess)
            {
                cancellationToken.ThrowIfCancellationRequested();

                SteamUser.LoggedOnCallback logonResult = null;
                await _ansiConsole.StatusSpinner().StartAsync("Connecting to Steam...", async ctx =>
                {
                    await ConnectToSteam(cancellationToken);

                    // Making sure that we have a valid access token before moving onto the login
                    ctx.Status = "Retrieving access token...";
                    await GetAccessTokenAsync(cancellationToken);

                    ctx.Status = "Logging in to Steam...";
                    logonResult = await AttemptSteamLogin(cancellationToken);
                });

                logonSuccess = HandleLogonResult(logonResult);

                retryCount++;
                if (!logonSuccess && retryCount >= MaxLoginRetries)
                {
                    throw new SteamKit2.Authentication.AuthenticationException("Unable to login to Steam!  Try again in a few moments...", logonResult.Result);
                }
                if (!logonSuccess)
                {
                    // The next try starts on a new connection, once this one's close was handled, so that the close
                    // cannot end the next try's wait.
                    _steamClient.Disconnect();
                    await _disconnected.Task.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                }
            }

            _ansiConsole.LogMarkupVerbose($"Connected to CM {Cyan(_steamClient.CurrentEndPoint)}");
        }

        private async Task GetAccessTokenAsync(CancellationToken cancellationToken = default)
        {
            if (_userAccountStore.AccessTokenIsValid())
            {
                return;
            }

            _ansiConsole.LogMarkupLine("Requesting new access token...");

            // Use secure authenticator if auth provider is available, otherwise use console
            IAuthenticator authenticator = _authProvider != null
                ? new SecureSteamAuthenticator(_authProvider, cancellationToken)
                : new UserConsoleAuthenticator();

            // Begin authenticating via credentials
            var authSession = await _steamClient.Authentication.BeginAuthSessionViaCredentialsAsync(new AuthSessionDetails
            {
                Username = _logonDetails.Username,
                Password = _logonDetails.Password,
                IsPersistentSession = true,
                Authenticator = authenticator
            }).WaitAsync(cancellationToken);

            // Starting polling Steam for authentication response
            // Pass cancellation token so we can abort if cancel-login is called
            // Also add a 3-minute timeout as a safety measure for device confirmation. Each question to the person moves
            // it, so that Steam still answers a code typed at the last moment and nobody is cut off before the time shown.
            using CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromMinutes(3));
            var questions = _authProvider as SocketAuthProvider;
            void MoveLimit(DateTime expiresAt) => limit.CancelAfter(expiresAt - DateTime.UtcNow + CodeAnswerTime);
            if (questions != null) questions.QuestionAsked += MoveLimit;
            // While Steam waits for the phone approval it also takes a Steam Guard code into this session; the next poll
            // then returns the tokens. Ends with the poll, so no code is asked for once the sign-in is over.
            using var phoneApprovalCode = _authProvider?.OnPhoneApprovalCode(
                code => authSession.SendSteamGuardCodeAsync(code, EAuthSessionGuardType.k_EAuthSessionGuardType_DeviceCode));

            try
            {
                var pollResponse = await authSession.PollingWaitForResultAsync(limit.Token);
                _userAccountStore.AccessToken = pollResponse.RefreshToken;
                _userAccountStore.Save();
            }
            catch (SteamKit2.Authentication.AuthenticationException authEx) when (authEx.Result == EResult.Expired)
            {
                // Steam's authentication session timed out (~2 minutes for mobile confirmation)
                throw new AuthenticationException("Authentication session expired. Please try again and confirm on your Steam Mobile App within 2 minutes, or use a 2FA code instead.");
            }
            catch (OperationCanceledException) when (limit.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new AuthenticationException("Authentication timed out waiting for device confirmation. Please try again.");
            }
            finally
            {
                if (questions != null) questions.QuestionAsked -= MoveLimit;
            }

            // Clearing password so it doesn't stay in memory
            _logonDetails.Password = null;
            GC.Collect();
        }

        private async Task ConfigureLoginDetailsAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // A login past its date is never sent, so Steam cannot refuse it. When it is only in memory, it is given up here:
            // the daemon would otherwise go on naming it, and LANCache Manager would keep the container for it. Only the
            // login of this account goes, never one that another process saved meanwhile.
            if (UserAccountStore.LoginSaveFailure != null && !_userAccountStore.AccessTokenIsValid())
            {
                _userAccountStore.EraseRefusedLogin();
            }
            // The console prompts take no token, so the waits for them end here.
            string username = await _userAccountStore.GetUsernameAsync(_ansiConsole, cancellationToken).WaitAsync(cancellationToken);

            _logonDetails = new SteamUser.LogOnDetails
            {
                Username = username,
                ShouldRememberPassword = true,
                Password = _userAccountStore.AccessTokenIsValid() ? null : await _userAccountStore.GetPasswordAsync(_ansiConsole, cancellationToken).WaitAsync(cancellationToken),
                LoginID = _userAccountStore.SessionId
            };
            _ansiConsole.LogMarkupLine($"Session LoginID set to: {_userAccountStore.SessionId} (0x{_userAccountStore.SessionId:X8})");
        }

        #region  Connecting to Steam

        // Used to busy wait until the connection attempt finishes in either a success or failure
        private bool _isConnecting;

        /// <summary>
        /// Attempts to establish a connection to the Steam network.
        /// Retries if necessary until successful connection is established
        /// </summary>
        /// <exception cref="SteamConnectionException">Throws if unable to connect to Steam</exception>
        [SuppressMessage("Naming", "VSTHRD200", Justification = "Retains the established method name.")]
        private async Task ConnectToSteam(CancellationToken cancellationToken = default)
        {
            _ansiConsole.LogMarkupVerbose($"Connecting with CellId: {Magenta(_steamClient.Configuration.CellID)}");
            var timeoutAfter = DateTime.Now.AddSeconds(30);

            // Busy waiting until the client has a successful connection established
            while (!_steamClient.IsConnected)
            {
                cancellationToken.ThrowIfCancellationRequested();

                _isConnecting = true;
                _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
                _steamClient.Connect();

                // Busy waiting until SteamKit2 either succeeds/fails the connection attempt
                while (_isConnecting)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    await _connected.Task.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                    if (DateTime.Now > timeoutAfter)
                    {
                        throw new SteamConnectionException("Timeout connecting to Steam...  Try again in a few moments");
                    }
                }
            }
            _ansiConsole.LogMarkupLine("Connected to Steam!");
        }

        #endregion

        #region Logging into Steam

        private SteamUser.LoggedOnCallback _loggedOnCallbackResult;

        [SuppressMessage("Maintainability", "CA1508:Avoid dead conditional code", Justification = "while() loop is not infinite.  _loggedOnCallbackResult is set after logging into Steam")]
        [SuppressMessage("Naming", "VSTHRD200", Justification = "Retains the established method name.")]
        private async Task<SteamUser.LoggedOnCallback> AttemptSteamLogin(CancellationToken cancellationToken = default)
        {
            var timeoutAfter = DateTime.Now.AddSeconds(30);
            // Need to reset this global result value, as it will be populated once the logon callback completes
            _loggedOnCallbackResult = null;
            _disconnected = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _loggedOn = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _logonRequested = true;

            _logonDetails.AccessToken = _userAccountStore.AccessToken;
            _ansiConsole.LogMarkupLine($"Logging in with LoginID: {_logonDetails.LoginID} (0x{_logonDetails.LoginID:X8})");
            _steamClient.GetHandler<SteamUser>().LogOn(_logonDetails);

            // Busy waiting for the callback to complete, then we can return the callback value synchronously
            while (_loggedOnCallbackResult == null)
            {
                cancellationToken.ThrowIfCancellationRequested();

                await _loggedOn.Task.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                if (DateTime.Now > timeoutAfter)
                {
                    throw new SteamLoginException("Timeout logging into Steam...  Try again in a few moments");
                }
            }
            return _loggedOnCallbackResult;
        }

        private bool HandleLogonResult(SteamUser.LoggedOnCallback logonResult)
        {
            _steamId = logonResult.ClientSteamID;

            var loggedOn = logonResult;

            // If the account has 2-Factor login enabled, then we will need to re-login with the supplied code
            if (loggedOn.Result == EResult.AccountLoginDeniedNeedTwoFactor)
            {
                _logonDetails.TwoFactorCode = _ansiConsole.Prompt(new TextPrompt<string>(LightYellow("2FA required for login.") +
                                                                                         $"  Please enter your {Cyan("Steam Guard code")} from your authenticator app : "));
                return false;
            }
            if (loggedOn.Result == EResult.TwoFactorCodeMismatch)
            {
                _logonDetails.TwoFactorCode = _ansiConsole.Prompt(new TextPrompt<string>(Red("Login failed. Incorrect Steam Guard code") +
                                                                                         "  Please try again : "));
                return false;
            }

            // Steam no longer accepts the saved login, for example after a password change.  It is erased, so the next
            // sign-in asks for the password.
            if (loggedOn.Result is EResult.InvalidPassword or EResult.InvalidSignature or EResult.AccessDenied
                or EResult.Expired or EResult.Revoked)
            {
                _ansiConsole.LogMarkupLine(Red("Steam refused the saved login!  Sign in again with your password."));
                _userAccountStore.EraseRefusedLogin();
                throw new SteamKit2.Authentication.AuthenticationException($"Steam refused the saved login : {loggedOn.Result}", loggedOn.Result);
            }
            // SteamGuard code required
            if (loggedOn.Result == EResult.AccountLogonDenied)
            {
                _logonDetails.AuthCode = _ansiConsole.Prompt(new TextPrompt<string>(LightYellow("This account is protected by Steam Guard.") +
                                                                                    "  Please enter the code sent to your email address:  "));
                return false;
            }
            if (loggedOn.Result == EResult.ServiceUnavailable)
            {
                throw new SteamLoginException("Unable to login to Steam : Service is unavailable");
            }
            if (loggedOn.Result != EResult.OK)
            {
                throw new SteamKit2.Authentication.AuthenticationException($"Unable to login to Steam.  An unknown error occurred : {loggedOn.Result}", loggedOn.Result);
            }

            if (_sentLogin != null) _userAccountStore.SetCredentialsFromToken(_sentLogin.Username, _sentLogin.RefreshToken);
            // The login in use could not be saved before, and the file may take it now.
            else if (UserAccountStore.LoginSaveFailure != null) _userAccountStore.Save();

            _ansiConsole.LogMarkupLine("Logged into Steam");

            // Forcing a garbage collect to remove stored password from memory
            if (_logonDetails.Password != null)
            {
                _logonDetails.Password = null;
                GC.Collect(3, GCCollectionMode.Forced);
            }

            return true;
        }

        public void Disconnect()
        {
            if (_disposed) return;
            InvalidateAuthentication(null);
            _authLost.Cancel();
            _pumpCts.Cancel();
            _steamClient.Disconnect();
            if (Task.CurrentId != _pump.Id) _pump.GetAwaiter().GetResult();
            _isConnecting = false;
            _connected.TrySetCanceled();
            _loggedOn.TrySetCanceled();
            _disconnected.TrySetCanceled();
        }

        #endregion

        #region LoadAccountLicenses

        /// <summary>
        /// Waits for the user's currently owned licenses(games) to be returned.
        /// The license query is triggered on application startup, and requires busy-waiting to receive the callback
        /// </summary>
        [SuppressMessage("Naming", "VSTHRD200", Justification = "Retains the established method name.")]
        public Task WaitForLicenseCallback(CancellationToken cancellationToken = default)
            => WaitForLicenseCallback(TimeSpan.FromSeconds(45), cancellationToken);

        [SuppressMessage("Naming", "VSTHRD200", Justification = "Retains the established method name.")]
        internal async Task WaitForLicenseCallback(TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _authLost.Token);
            try
            {
                try
                {
                    await _licenses.Task.WaitAsync(timeout, linked.Token);
                }
                catch (TimeoutException) when (Volatile.Read(ref _licenseListVersion) != 0)
                {
                    // The license list arrived before the limit; each package request enforces its own 40 s limit.
                    await _licenses.Task.WaitAsync(linked.Token);
                }
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new SteamConnectionException(SteamFailure.AuthLost, ex);
            }
            if (!IsAuthenticated) throw new SteamConnectionException(SteamFailure.AuthLost);
        }

        private void LicenseListCallback(LicenseListCallback licenseList)
        {
            if (licenseList.Result != EResult.OK)
            {
                _ansiConsole.MarkupLine(Red($"Unexpected error while retrieving license list : {licenseList.Result}"));
                _licenses.TrySetException(new SteamLoginException("Unable to retrieve user licenses!"));
                return;
            }
            var version = Interlocked.Increment(ref _licenseListVersion);
            _ = LoadLicensesAsync(licenseList.LicenseList.ToArray(), version);
        }

        private async Task LoadLicensesAsync(IReadOnlyCollection<LicenseListCallback.License> licenses, int version)
        {
            bool IsCurrent() => Volatile.Read(ref _licenseListVersion) == version;
            // The sign-in waits for the first list, so that one is asked for once and its failure ends the sign-in.  A
            // later list brings a change such as a bought game, and nothing else would ask for it again.
            int triesLeft = _licenses.Task.IsCompletedSuccessfully ? MaxLicenseListTries : 1;
            while (true)
            {
                triesLeft--;
                try
                {
                    Stopwatch timer = Stopwatch.StartNew();
                    await LicenseManager.LoadPackageInfo(licenses, IsCurrent);
                    if (!IsCurrent()) return;
                    WhileAuthenticated(() => _licenses.TrySetResult(true), _authLostToken);
                    _ansiConsole.LogMarkupLine($"Loaded {licenses.Count} account licenses", timer);
                    return;
                }
                catch (OperationCanceledException) when (_authLost.IsCancellationRequested)
                {
                    if (IsCurrent()) _licenses.TrySetCanceled();
                    return;
                }
                catch (Exception exception)
                {
                    // SteamKit ends a request Steam never answers as a canceled task.
                    FileLogger.LogException("Unable to load account licenses", exception);
                    if (triesLeft > 0 && IsCurrent() && IsAuthenticated) continue;
                    if (IsCurrent())
                    {
                        if (exception is OperationCanceledException) _licenses.TrySetCanceled();
                        else _licenses.TrySetException(exception);
                    }
                    return;
                }
            }
        }

        #endregion

        public void Dispose()
        {
            Disconnect();
            lock (_sessionLock)
            {
                if (_disposed) return;
                _disposed = true;
            }
            _pumpCts.Cancel();
            if (Task.CurrentId != _pump.Id) _pump.GetAwaiter().GetResult();
            _pumpCts.Dispose();
            _authLost.Dispose();
            if (_account.IsCompleted) CdnClient.Dispose();
            else _ = _account.ContinueWith(_ => CdnClient.Dispose(), CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }
}
