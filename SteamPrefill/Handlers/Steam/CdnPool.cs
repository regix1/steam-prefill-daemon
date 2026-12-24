namespace SteamPrefill.Handlers.Steam
{
    /// <summary>
    /// This class is primarily responsible for querying the Steam network for available CDN servers,
    /// and managing the current list of available servers.
    /// </summary>
    public sealed class CdnPool
    {
        private readonly IAnsiConsole _ansiConsole;
        private readonly Func<Task<Server[]>> _requestServersAsync;

        private readonly int _minimumServerCount = 5;
        private readonly int _maxRetries = 3;
        private readonly HashSet<string> _discardedHosts = new HashSet<string>();
        private readonly HashSet<Server> _borrowed = new();
        // The borrowed servers a status read holds, also one whose read was given up on while its download still runs.
        private readonly HashSet<Server> _statusReads = new();
        // The servers of status reads given up on while their manifest download still runs; no take waits for them.
        private readonly HashSet<Server> _givenUpStatusReads = new HashSet<Server>();
        // Completed and replaced, under _sync, whenever a server comes back or a status read lets one go.
        private TaskCompletionSource _statusReadTurn = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _sync = new();
        private bool _refilling;
        private Task _refill = Task.CompletedTask;
        private Task<Server[]> _serverRequest;
        private readonly Func<uint, uint, string, Task<(string Token, DateTime Expiration)>> _requestCdnAuthTokenAsync;
        private readonly TimeProvider _clock = TimeProvider.System;
        private readonly Dictionary<(uint DepotId, string Host), (string Token, DateTime Expiration)> _authorizations = new();
        private readonly Dictionary<(uint DepotId, string Host), Task<string>> _authorizationRequests = new();
        // Per host, the CDN-token requests that failed in a row since Steam last answered one or the server was taken.
        private readonly Dictionary<string, int> _failedTokenRequests = new Dictionary<string, int>();
        private readonly object _authorizationSync = new();

        public ConcurrentStack<Server> AvailableServerEndpoints = new ConcurrentStack<Server>();

        public CdnPool(IAnsiConsole ansiConsole, Steam3Session steamSession)
        {
            _ansiConsole = ansiConsole;
            _requestServersAsync = async () =>
                (await ManifestHandler.UntilSignInLostAsync(
                    steamSession.SendTimedAsync(() => steamSession.SteamContent.GetServersForSteamPipe(), TimeSpan.FromSeconds(15), steamSession.AuthLostToken),
                    steamSession)).ToArray();
            _requestCdnAuthTokenAsync = async (app, depot, host) =>
            {
                var auth = await steamSession.RequestAsync(
                    () => steamSession.SteamContent.GetCDNAuthToken(app, depot, host), steamSession.AuthLostToken);
                return auth.Result == EResult.OK && !string.IsNullOrWhiteSpace(auth.Token)
                    ? (auth.Token, auth.Expiration) : (null, DateTime.UtcNow.AddMinutes(2));
            };
        }

        /// <summary>
        /// Constructor used by the benchmark run command in order to avoid logging into Steam to get available CDN servers.
        /// Should not be used other than with the benchmark features.
        /// </summary>
        public CdnPool(IAnsiConsole ansiConsole, ConcurrentStack<Server> availableServers)
        {
            _ansiConsole = ansiConsole;
            AvailableServerEndpoints = availableServers;
            _requestServersAsync = () => Task.FromException<Server[]>(
                new InvalidOperationException("The benchmark CDN pool cannot request Steam servers."));
        }

        internal CdnPool(IAnsiConsole ansiConsole, Func<Task<Server[]>> requestServersAsync,
            Func<uint, uint, string, Task<(string Token, DateTime Expiration)>> requestCdnAuthTokenAsync = null,
            TimeProvider clock = null)
        {
            _ansiConsole = ansiConsole;
            _requestServersAsync = requestServersAsync;
            _requestCdnAuthTokenAsync = requestCdnAuthTokenAsync;
            _clock = clock ?? TimeProvider.System;
        }

        public string GetCachedCdnAuthToken(uint depotId, Server server)
        {
            lock (_authorizationSync)
                return _authorizations.TryGetValue((depotId, server.Host), out var value)
                    && value.Expiration > _clock.GetUtcNow().UtcDateTime.AddMinutes(1) ? value.Token : null;
        }

        internal int TokenRequestsFailedInARow(Server server)
        {
            if (server.Host == null)
            {
                return 0;
            }
            lock (_authorizationSync)
            {
                return _failedTokenRequests.GetValueOrDefault(server.Host);
            }
        }

        public Task<string> GetCdnAuthTokenAsync(uint appId, uint depotId, Server server, CancellationToken cancellationToken = default)
            => GetCdnAuthTokenAsync(appId, depotId, server, null, cancellationToken);

        internal async Task<string> GetCdnAuthTokenAsync(uint appId, uint depotId, Server server,
            string rejectedToken, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_requestCdnAuthTokenAsync == null) return null;
            var key = (depotId, server.Host);
            Task<string> request;
            TaskCompletionSource<string> completion = null;
            lock (_authorizationSync)
            {
                if (_authorizations.TryGetValue(key, out var value)
                    && value.Expiration > _clock.GetUtcNow().UtcDateTime.AddMinutes(string.IsNullOrWhiteSpace(value.Token) ? 0 : 1)
                    // A late 403 must not replace a newer token fetched by another downloader.
                    && (rejectedToken == null || value.Token != rejectedToken))
                    return value.Token;
                if (!_authorizationRequests.TryGetValue(key, out request))
                {
                    completion = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                    request = completion.Task;
                    _authorizationRequests.Add(key, request);
                }
            }
            // One Steam request per host/depot, independent of any individual chunk's cancellation.
            if (completion != null) _ = FetchAuthorizationAsync(appId, depotId, server.Host, rejectedToken, completion);
            return await request.WaitAsync(cancellationToken);
        }

        private async Task FetchAuthorizationAsync(uint appId, uint depotId, string host, string rejectedToken,
            TaskCompletionSource<string> completion)
        {
            var key = (depotId, host);
            try
            {
                var value = await _requestCdnAuthTokenAsync(appId, depotId, host);
                // Steam handing back the token the edge just refused would be asked for again on every later 403 for
                // this key, so the key is stored as refused, a blank token, until that token's own expiry.
                if (rejectedToken != null && value.Token == rejectedToken) value = (null, value.Expiration);
                lock (_authorizationSync)
                {
                    _authorizations[key] = value;
                    _authorizationRequests.Remove(key);
                    if (host != null)
                    {
                        _failedTokenRequests.Remove(host);
                    }
                }
                completion.TrySetResult(value.Expiration > _clock.GetUtcNow().UtcDateTime ? value.Token : null);
            }
            catch (Exception error)
            {
                lock (_authorizationSync)
                {
                    _authorizationRequests.Remove(key);
                    if (host != null)
                    {
                        _failedTokenRequests[host] = _failedTokenRequests.GetValueOrDefault(host) + 1;
                    }
                }
                completion.TrySetException(error);
            }
        }

        /// <summary>
        /// Gets a list of available CDN servers from the Steam network.
        /// Required to be called prior to using the class.
        /// </summary>
        /// <exception cref="CdnExhaustionException">If no servers are available for use, this exception will be thrown.</exception>
        public async Task PopulateAvailableServersAsync(
            CancellationToken cancellationToken = default)
        {
            Task refill;
            lock (_sync)
            {
                cancellationToken.ThrowIfCancellationRequested();
                StartRefillUnderLock();
                refill = _refill;
            }
            SteamPrefill.Api.PrefillRun.Current.Value?.Track(refill);
            await refill.WaitAsync(cancellationToken);
        }

        private void StartRefillUnderLock()
        {
            if (!_refilling)
            {
                _refilling = true;
                _refill = Task.Run(() => PopulateAsync(CancellationToken.None), CancellationToken.None);
            }
        }

        private async Task PopulateAsync(CancellationToken cancellationToken)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (AvailableServerEndpoints.Count >= _minimumServerCount)
                {
                    return;
                }

                _ansiConsole.LogMarkupVerbose($"Requesting available CDNs. Pool currently has {LightYellow(AvailableServerEndpoints.Count)} servers available," +
                                              $" below the desired count of {Cyan(_minimumServerCount)}");

                var retryCount = 0;
                var statusMessageBase = White(" Getting available CDN Servers... ");
                await _ansiConsole.StatusSpinner().StartAsync(statusMessageBase, async task =>
                {
                    while (AvailableServerEndpoints.Count < _minimumServerCount && retryCount <= _maxRetries)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        await RequestSteamCdnServersAsync(cancellationToken);

                        // Condition prevents the retry message from being displayed on the first run.
                        var retryMessage = retryCount > 0 ? LightYellow($"Retrying {retryCount}") : "";
                        task.Status($"{statusMessageBase} {retryMessage}");
                        await Task.Delay(retryCount * 250, cancellationToken);

                        retryCount++;
                    }
                });

                if (retryCount >= _maxRetries && AvailableServerEndpoints.Empty())
                {
                    throw new CdnExhaustionException("Request for Steam CDN servers timed out!");
                }
                if (AvailableServerEndpoints.Empty())
                {
                    throw new CdnExhaustionException("Unable to get available CDN servers from Steam!");
                }

                lock (_sync)
                {
                    AvailableServerEndpoints = AvailableServerEndpoints
                                               // "CDN" type servers always have a load of 0, seem to be the fastest
                                               .OrderByDescending(e => e.Load)
                                               .ToConcurrentStack();
                }
            }
            finally
            {
                lock (_sync)
                {
                    _refilling = false;
                    PassStatusReadTurn();
                }
            }
        }

        private async Task RequestSteamCdnServersAsync(CancellationToken cancellationToken)
        {
            Task<Server[]> requestTask;
            lock (_sync)
            {
                if (_serverRequest == null || _serverRequest.IsCompleted)
                    _serverRequest = Task.Run(_requestServersAsync, CancellationToken.None);
                requestTask = _serverRequest;
            }
            try
            {
                // GetServersForSteamPipe() is limited inside SendTimedAsync from when the account chain sends it, so
                // time spent queued behind other account requests does not count against its limit.
                Server[] returnedServers = await requestTask.WaitAsync(cancellationToken);

                // Filtering out non-cacheable CDNs.  HTTPS servers are included, as they appear to be able to be manually overridden to HTTP.
                // SteamCache type servers are Valve run.  CDN type servers appear to be ISP run.
                var cacheableServers = returnedServers
                                        .Where(e => (e.Type == "SteamCache" || e.Type == "CDN") && e.AllowedAppIds.Length == 0)
                                        .ToList();

                // Steam keeps listing a server after it has been dropped, so the refill has to leave it out itself.
                lock (_sync)
                {
                    var untriedServers = cacheableServers.Where(e => !_discardedHosts.Contains(e.Host)).ToList();
                    if (untriedServers.Count == 0)
                    {
                        // Every server Steam offers has already failed once.  Trying them again beats a pool that
                        // stays empty until the process restarts.
                        _discardedHosts.Clear();
                        untriedServers = cacheableServers;
                    }

                    AvailableServerEndpoints.PushRange(untriedServers.Where(server => !_borrowed.Any(active => active.Host == server.Host)).ToArray());
                    AvailableServerEndpoints = AvailableServerEndpoints
                                                .DistinctBy(e => e.Host)
                                                .ToConcurrentStack();
                    PassStatusReadTurn();
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ObserveFault(requestTask);
                throw;
            }
            // SteamKit ends a request Steam never answers as a canceled task after 10 s, before the 15 s limit.
            catch (Exception e) when (e is TimeoutException or OperationCanceledException or AsyncJobFailedException)
            {
                ObserveFault(requestTask);
                // Swallowed, so that we can retry and see if the next attempt succeeds
            }
        }

        private static void ObserveFault(Task task)
        {
            _ = task.ContinueWith(
                completedTask => _ = completedTask.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        /// <summary>
        /// Attempts to take an available connection from the pool.
        /// Once finished with the connection, it should be returned to the pool using <seealso cref="ReturnConnection"/>
        /// </summary>
        /// <returns>A valid Steam CDN server</returns>
        /// <exception cref="CdnExhaustionException">If no servers are available for use, this exception will be thrown.</exception>
        public Server TakeConnection()
        {
            lock (_sync)
            {
                if (!AvailableServerEndpoints.TryPop(out var server))
                {
                    throw new CdnExhaustionException("Available Steam CDN servers exhausted!  No more servers available to retry!  Try again in a few minutes");
                }

                _borrowed.Add(server);
                if (server.Host != null)
                {
                    lock (_authorizationSync)
                    {
                        _failedTokenRequests.Remove(server.Host);
                    }
                }
                _ansiConsole.LogMarkupVerbose($"Using CDN {Cyan(server.Host)}");
                return server;
            }
        }

        /// <summary>
        /// Takes a server for a prefill download or manifest read.  While the pool is empty and a live status read
        /// holds a server or a pool refill is running, waits for a server to come back rather than failing at once.
        /// </summary>
        /// <exception cref="CdnExhaustionException">If no servers are available for use, this exception will be thrown.</exception>
        public async Task<Server> TakePrefillConnectionAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                Task turn;
                lock (_sync)
                {
                    if (!AvailableServerEndpoints.IsEmpty || (!_refilling && _statusReads.Count == _givenUpStatusReads.Count))
                    {
                        return TakeConnection();
                    }
                    turn = _statusReadTurn.Task;
                }
                await turn.WaitAsync(cancellationToken);
            }
        }

        /// <summary>
        /// Takes a server for a status read, a cache check or a size estimate.  While another status read holds a
        /// server, a status read leaves the pool's last server to a prefill download and waits only while a live
        /// status read or pool refill can still return one; given-up reads whose abandoned downloads still run are
        /// not waited on.  Return the server with <seealso cref="ReturnConnection"/> or <seealso cref="DiscardConnectionAsync"/>.
        /// </summary>
        /// <exception cref="CdnExhaustionException">If no servers are available for use, this exception will be thrown.</exception>
        public async Task<Server> TakeStatusReadConnectionAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                Task turn;
                lock (_sync)
                {
                    if (AvailableServerEndpoints.Count > 1 || (_statusReads.Count == 0 && !AvailableServerEndpoints.IsEmpty))
                    {
                        var server = TakeConnection();
                        _statusReads.Add(server);
                        return server;
                    }
                    if (!_refilling && _statusReads.Count == _givenUpStatusReads.Count)
                    {
                        throw new CdnExhaustionException("Available Steam CDN servers exhausted!  No more servers available to retry!  Try again in a few minutes");
                    }
                    turn = _statusReadTurn.Task;
                }
                await turn.WaitAsync(cancellationToken);
            }
        }

        /// <summary>
        /// Marks a canceled status read's server as given up on while its abandoned manifest download finishes, so
        /// waiting takes stop waiting on it while the pool's last server remains reserved for prefills.
        /// </summary>
        public void GiveUpStatusRead(Server server)
        {
            lock (_sync)
            {
                if (_statusReads.Contains(server))
                {
                    _givenUpStatusReads.Add(server);
                    PassStatusReadTurn();
                }
            }
        }

        private void PassStatusReadTurn()
        {
            _statusReadTurn.TrySetResult();
            _statusReadTurn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        /// <summary>
        /// Returns a server to the pool of available servers, to be re-used later.
        /// Only valid server should be returned to the pool.
        /// </summary>
        /// <param name="server">The server that will be re-added to the pool.</param>
        public void ReturnConnection(Server server)
        {
            lock (_sync)
            {
                _borrowed.Remove(server);
                _statusReads.Remove(server);
                _givenUpStatusReads.Remove(server);
                if (!_discardedHosts.Contains(server.Host) && !AvailableServerEndpoints.Contains(server))
                {
                    AvailableServerEndpoints.Push(server);
                }
                PassStatusReadTurn();
            }
        }

        /// <summary>
        /// Drops a server that failed for a reason that indicts the server itself, so that it is not handed out
        /// again.  The pool is a stack, so a returned server would otherwise be the very next one taken, and
        /// Steam keeps listing the server, so a refill would otherwise bring it straight back.
        /// Tops the pool back up from Steam when dropping the server left it short.
        /// </summary>
        /// <param name="server">The server that will not be re-added to the pool.</param>
        public async Task DiscardConnectionAsync(Server server, CancellationToken cancellationToken = default)
        {
            _ansiConsole.LogMarkupVerbose($"Dropping CDN {Cyan(server.Host)}, it is not answering");
            Task refill;
            lock (_sync)
            {
                _borrowed.Remove(server);
                _discardedHosts.Add(server.Host);
                var wasStatusRead = _statusReads.Remove(server);
                _givenUpStatusReads.Remove(server);
                StartRefillUnderLock();
                refill = _refill;
                if (wasStatusRead)
                {
                    PassStatusReadTurn();
                }
            }
            SteamPrefill.Api.PrefillRun.Current.Value?.Track(refill);
            try
            {
                await refill.WaitAsync(cancellationToken);
            }
            catch (Exception error)
            {
                // The caller is ending on a failure of its own, which a failed top-up must not replace: a canceled
                // caller ends canceled even when the refill had already failed.  A pool the refill left empty is
                // reported by the next take.
                cancellationToken.ThrowIfCancellationRequested();
                FileLogger.LogException("Refilling the CDN pool failed", error);
            }
        }

        public static bool IsForbidden(Exception exception)
            => exception is HttpRequestException { StatusCode: HttpStatusCode.Forbidden };

        /// <summary>
        /// Whether a failed request says the server that answered it is unhealthy, rather than that the request
        /// itself was bad.  A missing chunk or a refused manifest is the same on every server, so it is not.
        /// 508 is left out, as it means the network is misconfigured and the callers treat it as fatal.
        /// </summary>
        public static bool IsServerFault(Exception exception)
        {
            return exception is TimeoutException
                   || exception is TaskCanceledException
                   || (exception is HttpRequestException webException
                       && webException.StatusCode >= HttpStatusCode.InternalServerError
                       && webException.StatusCode != HttpStatusCode.LoopDetected);
        }
    }
}
