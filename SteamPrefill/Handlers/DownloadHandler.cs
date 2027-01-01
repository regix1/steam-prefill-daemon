#nullable enable annotations

namespace SteamPrefill.Handlers
{
    public sealed class DownloadHandler : IDisposable
    {
        private const int MaxDownloadRetries = 2;

        // Per-request timeout to prevent indefinite hangs (2 minutes should be plenty for any chunk)
        private readonly TimeSpan _perRequestTimeout = TimeSpan.FromMinutes(2);

        private readonly IAnsiConsole _ansiConsole;
        private readonly CdnPool _cdnPool;
        private readonly HttpClient _client;
        private readonly IPrefillProgress _progress;

        /// <summary>
        /// The URL/IP Address where the Lancache has been detected.
        /// </summary>
        private string _lancacheAddress;

        public DownloadHandler(IAnsiConsole ansiConsole, CdnPool cdnPool, IPrefillProgress? progress = null)
            : this(ansiConsole, cdnPool, new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(10),
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(5),
                MaxConnectionsPerServer = 512
            }, null, progress)
        {
        }

        internal DownloadHandler(IAnsiConsole ansiConsole, CdnPool cdnPool, HttpMessageHandler handler,
            string? lancacheAddress, IPrefillProgress? progress = null)
        {
            _ansiConsole = ansiConsole;
            _cdnPool = cdnPool;
            _progress = progress ?? NullProgress.Instance;
            _lancacheAddress = lancacheAddress;

            _client = new HttpClient(handler);
            // Lancache requires this user agent in order to correctly identify and cache Valve's content servers
            _client.DefaultRequestHeaders.Add("User-Agent", "Valve/Steam HTTP Client 1.0");
            // Set a reasonable overall timeout (individual request timeouts are handled separately)
            _client.Timeout = TimeSpan.FromMinutes(10);
        }

        public async Task InitializeAsync()
        {
            if (_lancacheAddress == null)
            {
                _lancacheAddress = await LancacheIpResolver.ResolveLancacheIpAsync(_ansiConsole, AppConfig.SteamTriggerDomain);
            }
        }

        /// <summary>
        /// Attempts to download all queued requests.  If all downloads are successful, will return true.
        /// In the case of any failed downloads, the failed downloads will be retried up to 3 times.  If the downloads fail 3 times, then
        /// false will be returned
        /// </summary>
        /// <returns>True if all downloads succeeded.  False if any downloads failed 3 times in a row.</returns>
        public async Task<bool> DownloadQueuedChunksAsync(List<QueuedRequest> queuedRequests, DownloadArguments downloadArgs,
                                                          uint appId = 0, string? appName = null, CancellationToken cancellationToken = default)
        {
            await InitializeAsync();

            int retryCount = 0;
            var failedRequests = new ConcurrentBag<QueuedRequest>();
            // Set once any pass gets a request through, so a retry pass the source stops serving returns its failures
            // instead of reporting that not one byte arrived.
            var anyRequestSucceeded = false;
            await _ansiConsole.CreateSpectreProgress(downloadArgs.TransferSpeedUnit).StartAsync(async ctx =>
            {
                // Run the initial download - use Force flag to bypass Lancache's cache
                failedRequests = await AttemptDownloadAsync(ctx, "Downloading..", queuedRequests, downloadArgs,
                    forceRecache: downloadArgs.Force, appId: appId, appName: appName, cancellationToken: cancellationToken);
                anyRequestSucceeded |= failedRequests.Count < queuedRequests.Count;

                // Handle any failed requests.  A retry goes through the cache like the first pass: the cache fetches and
                // stores a chunk that failed on a miss, and answers one it already holds as a hit, so only a Force run
                // asks it to fetch again.
                while (failedRequests.Any() && retryCount < MaxDownloadRetries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    retryCount++;
                    var retried = failedRequests.ToList();
                    failedRequests = await AttemptDownloadAsync(ctx, $"Retrying  {retryCount}..", retried, downloadArgs,
                        forceRecache: downloadArgs.Force, appId: appId, appName: appName,
                        earlierPassSucceeded: anyRequestSucceeded, cancellationToken: cancellationToken);
                    anyRequestSucceeded |= failedRequests.Count < retried.Count;
                }
            });

            // Handling final failed requests
            if (failedRequests.IsEmpty)
            {
                return true;
            }

            _ansiConsole.LogMarkupError($"Download failed! {LightYellow(failedRequests.Count)} requests failed unexpectedly, see {LightYellow("app.log")} for more details.");
            _ansiConsole.WriteLine();

            // Web requests frequently fail due to transient errors, so displaying all errors to the user is unnecessary or even confusing.
            // However, if a request fails repeatedly then there might be an underlying issue preventing success.
            // The number of failures could approach in the thousands or even more, so rather than spam the console
            // we will instead log them as a batch to app.log
            foreach (var failedRequest in failedRequests)
            {
                FileLogger.LogExceptionNoStackTrace($"Request /depot/{failedRequest.DepotId}/chunk/{failedRequest.ChunkId} failed", failedRequest.LastFailureReason);
            }
            return false;
        }

        //TODO I don't like the number of parameters here, should maybe rethink the way this is written.
        /// <summary>
        /// Attempts to download the specified requests.  Returns a list of any requests that have failed for any reason.
        /// </summary>
        /// <param name="forceRecache">When specified, will cause the cache to delete the existing cached data for a request, and re-download it again.</param>
        /// <param name="earlierPassSucceeded">An earlier pass of the same download got a request through, so the source did serve.</param>
        /// <returns>A list of failed requests</returns>
        public async Task<ConcurrentBag<QueuedRequest>> AttemptDownloadAsync(ProgressContext ctx, string taskTitle, List<QueuedRequest> requestsToDownload,
                                                                                DownloadArguments downloadArgs, bool forceRecache = false,
                                                                                uint appId = 0, string? appName = null, bool earlierPassSucceeded = false,
                                                                                CancellationToken cancellationToken = default)
        {
            double requestTotalSize = requestsToDownload.Sum(e => e.CompressedLength);
            var progressTask = ctx.AddTask(taskTitle, new ProgressTaskSettings { MaxValue = requestTotalSize });

            var failedRequests = new ConcurrentBag<QueuedRequest>();
            long bytesDownloaded = 0;
            var startTime = DateTime.UtcNow;
            long lastProgressReportTicks = 0;
            var progressThrottle = TimeSpan.FromMilliseconds(500);

            // The per-request timeout bounds one chunk, but nothing bounded the walk itself, so a cache that
            // answers nothing costs that timeout on every request still queued.  A queue holds tens of thousands
            // of chunks, which turns into hours of silence.  Two full waves failing in a row, with nothing arriving
            // between them, is a source that is not serving, before or after its first success, so the rest of the
            // queue is abandoned instead of walked.  Two waves rather than one, because one wave in flight can fail
            // together on one bad moment and then recover.  "In a row" is in the order requests finish.
            var consecutiveFailures = 0;
            // Holds 0 while the source serves, and the failure count that tripped the check once it does not.
            var sourceIsDown = 0;

            // A run's limit can be raised while it downloads, so its workers are sized from the process ceiling
            // and the budget's permits hold the run to its current limit.
            var run = PrefillRun.Current.Value;
            var workers = run == null ? downloadArgs.MaxConcurrentRequests : run.Budget.MaxConcurrentRequests;

            var cdnServer = await _cdnPool.TakePrefillConnectionAsync(cancellationToken);
            try
            {
                // Each depot's token is asked for before any chunk holds a permit, so the chunks below read it from the
                // cache.  A failed request caches nothing, so each chunk then asks again on its own and a failure there
                // costs only that chunk, as it would without this step.
                foreach (var depotId in requestsToDownload.Select(e => e.DepotId).Distinct())
                {
                    try
                    {
                        await _cdnPool.GetCdnAuthTokenAsync(appId, depotId, cdnServer, cancellationToken);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        // Recorded by the chunk's own request below, which sends it again.
                    }
                }

                await Parallel.ForEachAsync(requestsToDownload, new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = cancellationToken }, body: async (request, ct) =>
                {
                    var url = $"http://{_lancacheAddress}/depot/{request.DepotId}/chunk/{request.ChunkId}";
                    if (forceRecache)
                    {
                        url += "?nocache=1";
                    }
                    IDisposable? permit = null;
                    CancellationTokenSource? requestTimeoutCts = null;
                    CancellationTokenSource? linkedCts = null;
                    // Two waves of the run's start limit until a permit is held.
                    var failuresBeforeSourceIsDown = downloadArgs.MaxConcurrentRequests * 2;

                    // Takes a permit and starts the per-request timeout, or abandons the request once the source is down.
                    // Called again after a token refresh, which is waited on without a permit.
                    async Task<bool> StartRequestAsync()
                    {
                        // Every acquire of one run passes the run's start value; a changed limit is applied by the budget.
                        permit = run == null ? null : await run.Budget.AcquireAsync(run.OperationId, downloadArgs.MaxConcurrentRequests, ct);
                        // Checked after the permit, so requests that waited behind a failing wave are abandoned too.
                        if (Volatile.Read(ref sourceIsDown) != 0)
                        {
                            // A reason of its own, with no status code, so the abandon never drops the server and the
                            // request does not carry an earlier pass's reason into this one.
                            request.LastFailureReason = new HttpRequestException(
                                "Not sent: the requests before it failed in a row, so the rest of the queue was abandoned.");
                            failedRequests.Add(request);
                            return false;
                        }

                        // Two waves of the run's current limit, read while this request's permit keeps the run's queue in
                        // the budget, so a limit changed mid-run moves the threshold with it.
                        failuresBeforeSourceIsDown = (run == null ? downloadArgs.MaxConcurrentRequests : run.Budget.LimitFor(run.OperationId)) * 2;

                        // Created once the permit is held, so the timeout counts only the request and never the wait.
                        // This ensures that individual requests don't hang indefinitely even if the main token doesn't have a timeout
                        linkedCts?.Dispose();
                        requestTimeoutCts?.Dispose();
                        requestTimeoutCts = new CancellationTokenSource(_perRequestTimeout);
                        linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, requestTimeoutCts.Token);
                        return true;
                    }

                    // One failed entry and one step of the failures in a row per attempt, also when it failed after a
                    // token refresh, because that retry stays inside this one attempt.
                    void RecordFailure(Exception reason)
                    {
                        request.LastFailureReason = reason;
                        failedRequests.Add(request);
                        if (Interlocked.Increment(ref consecutiveFailures) >= failuresBeforeSourceIsDown)
                        {
                            Interlocked.CompareExchange(ref sourceIsDown, failuresBeforeSourceIsDown, 0);
                        }
                    }

                    // A token request that fails is Steam failing, not the cache or the edge, so the chunk fails without a
                    // step toward the source being down and with a reason that does not drop the edge.  A session that
                    // stopped answering leaves as it is, and ends the download as a Steam failure.  So do two Steam token
                    // requests for this server failing in a row: SteamKit ends a job Steam never answers after 10 s as a
                    // canceled task, and every chunk left in the queue would wait that long for a token that is not coming.
                    // The pool counts actual Steam requests rather than waiting chunks or cached token reads, so one shared
                    // refresh failing across every worker never ends the download on its own.
                    async Task<(bool Authorized, string? Token)> AuthorizeAsync(string? rejectedToken)
                    {
                        try
                        {
                            var token = await _cdnPool.GetCdnAuthTokenAsync(appId, request.DepotId, cdnServer, rejectedToken, ct);
                            return (true, token);
                        }
                        catch (Exception e) when (e is not SteamConnectionException && !ct.IsCancellationRequested)
                        {
                            request.LastFailureReason = new HttpRequestException("Steam did not answer the chunk's CDN token request.", e);
                            failedRequests.Add(request);
                            if (_cdnPool.TokenRequestsFailedInARow(cdnServer) >= 2)
                            {
                                throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable, e) { Stage = "cdn-token" };
                            }
                            return (false, null);
                        }
                    }

                    try
                    {
                        // Taken before the permit, so a chunk waiting on Steam for its token holds no share of the run's
                        // limit.  The token was asked for before the loop, so this is normally a cached read.
                        var (authorized, token) = await AuthorizeAsync(null);
                        if (!authorized || !await StartRequestAsync())
                        {
                            return;
                        }
                        var response = await SendChunkRequestAsync(url, cdnServer, token, linkedCts.Token);
                        if (response.StatusCode == HttpStatusCode.Forbidden)
                        {
                            response.Dispose();
                            // The refresh is a Steam request too, so the permit goes back while it is waited on.
                            permit?.Dispose();
                            permit = null;
                            (authorized, token) = await AuthorizeAsync(token);
                            if (!authorized)
                            {
                                return;
                            }
                            if (string.IsNullOrWhiteSpace(token))
                                throw new HttpRequestException("CDN refused the chunk and no authorization was available.", null, HttpStatusCode.Forbidden);
                            if (!await StartRequestAsync())
                            {
                                return;
                            }
                            // One same-edge retry per chunk; persistent refusals follow the existing bounded failure path.
                            response = await SendChunkRequestAsync(url, cdnServer, token, linkedCts.Token);
                        }
                        using (response)
                        {
                            response.EnsureSuccessStatusCode();
                            using Stream responseStream = await response.Content.ReadAsStreamAsync(linkedCts.Token);

                            // Use larger buffer for more efficient reads (64KB instead of 4KB)
                            var buffer = new byte[65536];
                            // Don't save the data anywhere, so we don't have to waste time writing it to disk.
                            long chunkBytes = 0;
                            int count;
                            while ((count = await responseStream.ReadAsync(buffer, linkedCts.Token)) != 0)
                            {
                                Interlocked.Add(ref bytesDownloaded, count);
                                run?.AddBytes(appId, count);
                                chunkBytes += count;
                            }
                            // The compressed length is what the CDN sends.  A manifest may leave it out, and it is 0 then.
                            if (request.CompressedLength > 0 && chunkBytes != request.CompressedLength)
                            {
                                throw new IOException("The chunk response did not match its expected length.");
                            }
                        }
                        Volatile.Write(ref consecutiveFailures, 0);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        // Main cancellation requested - don't add to failed requests, just exit
                        throw;
                    }
                    catch (SteamConnectionException)
                    {
                        throw;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        // Another chunk left the pass, which ended this one.  It says nothing about the edge.
                    }
                    catch (OperationCanceledException) when (requestTimeoutCts?.IsCancellationRequested == true)
                    {
                        // Per-request timeout - treat as a failure that can be retried
                        RecordFailure(new TimeoutException($"Request timed out after {_perRequestTimeout.TotalSeconds} seconds"));
                    }
                    catch (Exception e)
                    {
                        RecordFailure(e);
                    }
                    finally
                    {
                        permit?.Dispose();
                        linkedCts?.Dispose();
                        requestTimeoutCts?.Dispose();
                    }

                    progressTask.Increment(request.CompressedLength);

                    // Report progress via IPrefillProgress (throttled)
                    var downloaded = PrefillRun.Current.Value?.Bytes(appId.ToString(System.Globalization.CultureInfo.InvariantCulture)) ?? Interlocked.Read(ref bytesDownloaded);
                    var now = DateTime.UtcNow;
                    var lastTicks = Interlocked.Read(ref lastProgressReportTicks);
                    var lastReport = lastTicks == 0 ? DateTime.MinValue : new DateTime(lastTicks);
                    if (now - lastReport >= progressThrottle)
                    {
                        Interlocked.Exchange(ref lastProgressReportTicks, now.Ticks);
                        var elapsed = now - startTime;
                        var bytesPerSecond = elapsed.TotalSeconds > 0 ? downloaded / elapsed.TotalSeconds : 0;

                        _progress.OnDownloadProgress(new DownloadProgressInfo
                        {
                            AppId = appId,
                            AppName = appName ?? $"App {appId}",
                            TotalBytes = (long)requestTotalSize,
                            BytesDownloaded = downloaded,
                            BytesPerSecond = bytesPerSecond,
                            Elapsed = elapsed
                        });
                    }
                });
            }
            finally
            {
                // Before the server is dropped, because a canceled drop throws and would skip a report behind it.
                _progress.OnDownloadProgress(new DownloadProgressInfo
                {
                    AppId = appId,
                    AppName = appName ?? $"App {appId}",
                    TotalBytes = (long)requestTotalSize,
                    BytesDownloaded = PrefillRun.Current.Value?.Bytes(appId.ToString(System.Globalization.CultureInfo.InvariantCulture)) ?? Interlocked.Read(ref bytesDownloaded),
                    Elapsed = DateTime.UtcNow - startTime
                });

                //TODO In the scenario where a user still had all requests fail, potentially display a warning that there is an underlying issue
                // A missing chunk is the same on every server, and so is a 403 that outlasted the token refresh or had
                // no authorization to send, which is Steam refusing the depot to this account.  So only a failure that
                // indicts this server drops it.
                if (failedRequests.Any(e => CdnPool.IsServerFault(e.LastFailureReason)))
                {
                    await _cdnPool.DiscardConnectionAsync(cdnServer, cancellationToken);
                }
                else
                {
                    _cdnPool.ReturnConnection(cdnServer);
                }
            }

            // Making sure the progress bar is always set to its max value, in-case some unexpected error leaves the progress bar showing as unfinished
            progressTask.Increment(progressTask.MaxValue);

            // Thrown out here rather than from inside the loop, where the catch-all above would record it as one
            // more failed request, and where several bodies throwing at once would arrive as an AggregateException
            // with this message buried in it.  The connection has already been discarded or returned above.
            // Only a download in which nothing arrived throws.  After a byte arrived, or a success in an earlier pass,
            // the source did serve, so the failed and abandoned requests go back to the caller instead of failing the
            // app with a message that says nothing ever arrived.  The bytes are counted per read, so a request whose
            // body stalled after its first bytes counts too; under a run the count spans every pass of the app.
            var bytesArrived = run?.Bytes(appId.ToString(System.Globalization.CultureInfo.InvariantCulture)) ?? Interlocked.Read(ref bytesDownloaded);
            if (Volatile.Read(ref sourceIsDown) != 0 && bytesArrived == 0 && !earlierPassSucceeded)
            {
                throw new TimeoutException(
                    $"Gave up downloading from {_lancacheAddress}.  The first {Volatile.Read(ref sourceIsDown)} requests for {cdnServer.Host} all failed " +
                    "and not one byte arrived, so the rest of the queue was abandoned rather than waiting on every remaining chunk.  " +
                    "Check that the cache is running and that it can reach the internet.");
            }

            return failedRequests;
        }

        private async Task<HttpResponseMessage> SendChunkRequestAsync(
            string url, Server server, string token, CancellationToken cancellationToken)
        {
            if (!string.IsNullOrWhiteSpace(token))
                url += (url.Contains('?') ? "&" : "?") + token.TrimStart('?', '&');
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Host = server.Host;
            return await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        }

        public void Dispose()
        {
            _client?.Dispose();
        }
    }
}
