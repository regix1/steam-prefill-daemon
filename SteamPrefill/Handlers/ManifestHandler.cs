namespace SteamPrefill.Handlers
{
    /// <summary>
    /// Responsible for downloading manifests from Steam, as well as loading previously saved manifests from disk.
    ///
    /// A manifest lists the files for a depot, as well as where they can be downloaded on Steam's CDN.
    /// A manifest typically represents a single "version" of a depot, so subsequent updates to the depot will have
    /// a different manifest.
    /// </summary>
    public sealed class ManifestHandler
    {
        private readonly IAnsiConsole _ansiConsole;
        private readonly CdnPool _cdnPool;
        private readonly Func<DepotInfo, Task<ulong>> _requestManifestCodeAsync;
        private readonly Func<DepotInfo, ulong, Server, string, Task<DepotManifest>> _downloadManifestAsync;
        private static readonly ConcurrentDictionary<string, SemaphoreSlim> ManifestLocks = new(StringComparer.Ordinal);

        private const int MaxRetries = 3;

        public ManifestHandler(IAnsiConsole ansiConsole, CdnPool cdnPool, Steam3Session steam3Session)
        {
            _ansiConsole = ansiConsole;
            _cdnPool = cdnPool;
            _requestManifestCodeAsync = depot => UntilSignInLostAsync(
                steam3Session.SendTimedAsync(() => steam3Session.SteamContent.GetManifestRequestCode(
                    depot.DepotId,
                    depot.ManifestRequestAppId,
                    depot.ManifestId.Value,
                    "public"), TimeSpan.FromSeconds(15), steam3Session.AuthLostToken), steam3Session);
            // Called directly rather than through the one-at-a-time Steam request chain: it is an HTTP request to a CDN
            // edge, not an account request, and on the chain it held up every account request behind it and, past the
            // chain's timeout, made the session refuse requests until the next sign-in.  SteamKit's client bounds it
            // instead: 60 s to the headers (Client.RequestTimeout, set in Steam3Session) and 60 s for the body
            // (Client.ResponseBodyTimeout) when the reply has a Content-Length; a reply without one is read with no
            // limit.  A canceled run does not wait for that: PrefillRun.ReleaseAsync gives up on a call already sent
            // after a short time, and the call ends by itself.  Losing the sign-in ends the wait at once, as a Steam
            // failure that says nothing about the edge.
            _downloadManifestAsync = (depot, manifestRequestCode, server, token) => UntilSignInLostAsync(
                steam3Session.CdnClient.DownloadManifestAsync(
                    depot.DepotId,
                    depot.ManifestId.Value,
                    manifestRequestCode,
                    server,
                    cdnAuthToken: token), steam3Session);
        }

        // A status check reads manifests on its own command's token, which a lost sign-in does not cancel, so the wait
        // ends here as a lost sign-in rather than as a cancel the callers take for a slow edge or a timed out request.
        internal static async Task<T> UntilSignInLostAsync<T>(Task<T> request, Steam3Session steam3Session)
        {
            try
            {
                return await request.WaitAsync(steam3Session.AuthLostToken);
            }
            catch (OperationCanceledException exception) when (steam3Session.AuthLostToken.IsCancellationRequested)
            {
                throw new SteamConnectionException(SteamFailure.AuthLost, exception);
            }
        }

        internal ManifestHandler(
            IAnsiConsole ansiConsole,
            CdnPool cdnPool,
            Func<DepotInfo, Task<ulong>> requestManifestCodeAsync,
            Func<DepotInfo, ulong, Server, Task<DepotManifest>> downloadManifestAsync)
            : this(ansiConsole, cdnPool, requestManifestCodeAsync, (depot, code, server, _) => downloadManifestAsync(depot, code, server))
        {
        }

        internal ManifestHandler(
            IAnsiConsole ansiConsole,
            CdnPool cdnPool,
            Func<DepotInfo, Task<ulong>> requestManifestCodeAsync,
            Func<DepotInfo, ulong, Server, string, Task<DepotManifest>> downloadManifestAsync)
        {
            _ansiConsole = ansiConsole;
            _cdnPool = cdnPool;
            _requestManifestCodeAsync = requestManifestCodeAsync;
            _downloadManifestAsync = downloadManifestAsync;
        }

        /// <summary>
        /// Downloads all of the manifests for a list of specified depots.
        /// Will retry up to 3 times, in the case of transient errors.
        /// If the download for a manifest has failed 3 times, the depot is removed from <paramref name="depots"/> and
        /// returned as skipped, so that the caller can tell that the app was not fully downloaded.
        /// </summary>
        public async Task<(List<Manifest> Manifests, List<DepotInfo> SkippedDepots)> GetAllManifestsAsync(
            List<DepotInfo> depots,
            CancellationToken cancellationToken = default)
        {
            var gates = depots.Select(depot => depot.ManifestFileName).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)
                .Select(path => ManifestLocks.GetOrAdd(path, _ => new SemaphoreSlim(1, 1))).ToArray();
            var acquired = 0;
            try
            {
                foreach (var gate in gates) { await gate.WaitAsync(cancellationToken); acquired++; }
                cancellationToken.ThrowIfCancellationRequested();
                _ansiConsole.LogMarkupVerbose($"Downloading manifests for {Magenta(depots.Count)} depots");

                var depotManifests = new List<Manifest>();
                var skippedDepots = new List<DepotInfo>();

                // Loading manifests already on disk in parallel
                var cachedManifestTasks = depots.Where(e => ManifestIsCached(e))
                                                            .Select(e => LoadCachedManifestAsync(e, cancellationToken))
                                                            .ToList();
                var resultManifests = await Task.WhenAll(cachedManifestTasks);
                depotManifests.AddRange(resultManifests.Where(e => e != null));

                // Downloading un-cached depots from the internet
                foreach (var depot in depots.Where(e => !ManifestIsCached(e)).ToList())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    for (var attempt = 1; attempt <= MaxRetries; attempt++)
                    {
                        try
                        {
                            var manifest = await GetSingleManifestAsync(depot, cancellationToken);
                            depotManifests.Add(manifest);
                            break;
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (SteamConnectionException) { throw; }
                        catch (Exception e)
                        {
                            if (e is TaskCanceledException || e is TimeoutException)
                            {
                                _ansiConsole.LogMarkupError($"Manifest request timed out for depot {Cyan(depot.Name.EscapeMarkup())} - {LightYellow(depot.DepotId)}.  Retrying...");
                            }
                            else if (e is SteamKitWebRequestException && e.Message.Contains("508"))
                            {
                                _ansiConsole.LogMarkupError("   An infinite loop was detected while downloading manifests.\n" +
                                                                "   This likely means that there is an issue with your network configuration.\n" +
                                                                "   Please check your configuration, and retry again.\n");
                                throw new InfiniteLoopException("Infinite loop detected while downloading manifests");
                            }
                            else
                            {
                                // Default catch all message
                                _ansiConsole.LogMarkupError($"   An unexpected error ({e.GetType()}) occurred while downloading manifests.  Retrying...");
                            }
                            FileLogger.LogException("An exception occurred while downloading manifests", e);
                        }

                        if (attempt >= MaxRetries)
                        {
                            // Every remaining failure costs a single depot.  Cancellation and the 508 infinite loop are
                            // rethrown above instead, as neither is fixed by moving on to the next depot.
                            _ansiConsole.LogMarkupError(
                                $"Unable to download manifest for depot {LightYellow(depot.DepotId)} after {MaxRetries} attempts.  Skipping this depot...");
                            depots.Remove(depot);
                            skippedDepots.Add(depot);
                            break;
                        }

                        await Task.Delay(500 * attempt, cancellationToken);
                    }
                }
                return (depotManifests, skippedDepots);
            }
            finally { for (var index = acquired - 1; index >= 0; index--) gates[index].Release(); }
        }

        /// <summary>
        /// Loads a manifest that was previously saved to disk.  A manifest file that can no longer be read is deleted,
        /// so that the depot falls through to the download path below.
        /// </summary>
        private async Task<Manifest> LoadCachedManifestAsync(DepotInfo depot, CancellationToken cancellationToken)
        {
            try
            {
                return await GetSingleManifestAsync(depot, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                _ansiConsole.LogMarkupError($"Unable to read the saved manifest for depot {LightYellow(depot.DepotId)}.  Downloading it again...");
                FileLogger.LogException("An exception occurred while loading a saved manifest", e);
                File.Delete(depot.ManifestFileName);
                return null;
            }
        }

        /// <summary>
        /// Requests a depot's manifest from Steam's servers, or if it has been requested before,
        /// it will load the manifest from disk.
        /// </summary>
        /// <param name="depot">The depot to download a manifest for</param>
        /// <returns>A manifest file</returns>
        /// <exception cref="ManifestException">Throws if no manifest was returned by Steam</exception>
        private async Task<Manifest> GetSingleManifestAsync(
            DepotInfo depot,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ManifestIsCached(depot))
            {
                return Manifest.LoadFromFile(depot.ManifestFileName);
            }

            _ansiConsole.LogMarkupVerbose($"Downloading manifest {LightYellow(depot.ManifestId)} for depot {Cyan(depot.DepotId)}");

            ManifestRequestCode manifestRequestCode = await GetManifestRequestCodeAsync(
                depot,
                cancellationToken);

            var run = SteamPrefill.Api.PrefillRun.Current.Value;
            // A status read, a cache check or a size estimate, sizes several apps at once, so it leaves a server to a
            // prefill downloading beside it, while a prefill waits for a live status read to return a server.
            var server = run == null
                ? await _cdnPool.TakeStatusReadConnectionAsync(cancellationToken)
                : await _cdnPool.TakePrefillConnectionAsync(cancellationToken);
            DepotManifest manifest;
            Task<DepotManifest> downloadTask = null;
            var serverIsDown = false;

            // One request to the edge, holding a share of the run's request limit only while the edge is asked.
            async Task<DepotManifest> SendAsync(string token)
            {
                var permit = run == null ? null : await run.Budget.AcquireAsync(run.OperationId, run.Options.MaxConcurrency, cancellationToken);
                try
                {
                    // Called inside the try so that a client which throws before returning its task still gives
                    // back its permit, and the connection is not lost with it.
                    downloadTask = _downloadManifestAsync(depot, manifestRequestCode.Code, server, token);
                    run?.Track(downloadTask);
                    // Bounded so that a CDN edge which accepts the connection and then goes silent fails this
                    // attempt instead of stalling the whole prefill.  A TimeoutException is a server fault, so
                    // the edge is discarded below and the retry takes a different one.  Kept short because the
                    // caller retries three times: a dead edge has to be given up on in the time a person will
                    // wait, not three times the time one attempt is allowed.
                    return await downloadTask.WaitAsync(TimeSpan.FromSeconds(20), cancellationToken);
                }
                // A server error or a timed out request is the server's fault, not the depot's.  508 is left to the
                // caller's infinite loop check, as it means the network is misconfigured rather than the server
                // being bad.
                catch (Exception e) when (CdnPool.IsServerFault(e) && !cancellationToken.IsCancellationRequested)
                {
                    serverIsDown = true;
                    throw;
                }
                finally
                {
                    if (permit != null)
                    {
                        // A request still running is held to the run's limit until it ends, unless this attempt gave
                        // up on its edge: the retry on the next edge needs the permit after the 20 s bound, not after
                        // SteamKit's own 60 s timeout for the abandoned request.
                        if (downloadTask != null && !downloadTask.IsCompleted && !serverIsDown)
                        {
                            _ = downloadTask.ContinueWith(completed => { _ = completed.Exception; permit.Dispose(); },
                                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                        }
                        else permit.Dispose();
                    }
                }
            }

            try
            {
                var token = _cdnPool.GetCachedCdnAuthToken(depot.DepotId, server);
                try
                {
                    manifest = await SendAsync(token);
                }
                catch (Exception e) when (CdnPool.IsForbidden(e))
                {
                    // The new token is an account request on Steam's one-at-a-time chain, so it is waited on with no
                    // permit held and outside the edge's 20 s bound, as the chunk path does.
                    token = await _cdnPool.GetCdnAuthTokenAsync(depot.ManifestRequestAppId, depot.DepotId, server,
                        token, cancellationToken);
                    if (string.IsNullOrWhiteSpace(token)) throw;
                    _ansiConsole.LogMarkupVerbose($"Retrying CDN {Cyan(server.Host)} with depot authorization");
                    manifest = await SendAsync(token);
                }
                if (manifest == null)
                {
                    throw new ManifestException($"Unable to download manifest for depot {depot.Name} - {depot.DepotId}.  Manifest request received no response.");
                }
            }
            // Returning a down server would put it straight back on top of the stack for the retry to take again,
            // which is how a single dead edge failed every download for the life of the process.  A 403, with no
            // token to send or after a fresh one, is Steam refusing this account the depot, which is the same on
            // every edge, so the edge is kept.
            catch (Exception) when (serverIsDown)
            {
                await _cdnPool.DiscardConnectionAsync(server, cancellationToken);
                throw;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && downloadTask is { IsCompleted: false })
            {
                _cdnPool.GiveUpStatusRead(server);
                ReturnConnectionAfterCompletion(downloadTask, server);
                throw;
            }
            catch (Exception)
            {
                _cdnPool.ReturnConnection(server);
                throw;
            }
            _cdnPool.ReturnConnection(server);

            var protoManifest = new Manifest(manifest, depot);
            cancellationToken.ThrowIfCancellationRequested();
            if (AppConfig.NoLocalCache)
            {
                return protoManifest;
            }

            try
            {
                protoManifest.SaveToFile(depot.ManifestFileName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The manifest is in memory, so a cache file that cannot be written must not cost the depot.
                FileLogger.LogException($"Could not save the manifest of depot {depot.DepotId}", ex);
            }
            return protoManifest;
        }

        private void ReturnConnectionAfterCompletion(Task downloadTask, Server server)
        {
            _ = downloadTask.ContinueWith(
                completedTask =>
                {
                    _ = completedTask.Exception;
                    _cdnPool.ReturnConnection(server);
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        /// <summary>
        /// Requests a ManifestRequestCode for the specified depot.  Each depot will have a unique code, that gets rotated every 5 minutes.
        /// These manifest codes are not unique to a user, so they will be used by all users in the same 5 minute window.
        ///
        /// These manifest codes act as a form of "authorization" for the CDN.  You can only download a manifest if your account has access to the
        /// specified depot, so since the CDN itself doesn't check for access, this will prevent unauthorized depot downloads
        ///
        /// https://steamdb.info/blog/manifest-request-codes/
        /// </summary>
        /// <param name="depot">The depot to request a manifest code for</param>
        /// <returns>A manifest code valid for 5 minutes.</returns>
        /// <exception cref="ManifestException">Throws if no valid manifest code was found</exception>
        private async Task<ManifestRequestCode> GetManifestRequestCodeAsync(
            DepotInfo depot,
            CancellationToken cancellationToken)
        {
            // This is a small control call that returns a single number, so the account chain limits it to 15 seconds
            // from when it is sent (not while queued behind another request).  A timeout means the Steam session
            // stopped answering: it ends the run as a Steam failure rather than costing one of the caller's three
            // attempts.  SteamKit ends a job Steam never answers after 10 s as a canceled task, before that bound, so
            // a non-caller cancellation ends the run the same way.
            var request = _requestManifestCodeAsync(depot);
            SteamPrefill.Api.PrefillRun.Current.Value?.Track(request);
            ulong manifestRequestCode;
            try { manifestRequestCode = await request.WaitAsync(cancellationToken); }
            catch (Exception exception) when (exception is TimeoutException
                                              || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable, exception) { Stage = "manifest-code" };
            }

            // If we could not get the manifest code, this is a fatal error, as it we can't download the manifest without it.
            if (manifestRequestCode == 0)
            {
                throw new ManifestException($"No manifest request code was returned for {depot.DepotId} {depot.ManifestId.Value}");
            }

            return new ManifestRequestCode
            {
                Code = manifestRequestCode
            };
        }

        internal static bool ManifestIsCached(DepotInfo depot)
        {
            return !AppConfig.NoLocalCache && File.Exists(depot.ManifestFileName);
        }
    }
}
