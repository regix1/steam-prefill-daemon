#nullable enable

namespace SteamPrefill.Api;

/// <summary>
/// High-level programmatic API for Steam Prefill operations.
/// Use this instead of SteamManager for non-CLI applications.
/// </summary>
public sealed class SteamPrefillApi : IDisposable
{
    private readonly ISteamAuthProvider _authProvider;
    private readonly IPrefillProgress _progress;
    private readonly Action<Action>? _commitCredentials;
    private readonly TimeProvider _clock;
    private readonly int _maxConcurrentRequests;
    private readonly AutoLoginCredentials? _sentLogin;
    public event Action<EResult?>? AuthenticationLost;

    private SteamManager? _steamManager;

    // In-memory cache for selected apps in daemon mode - avoids file I/O issues in containers
    private List<uint>? _selectedAppsCache;
    private volatile bool _isInitialized;
    private volatile bool _isDisposed;
    private readonly object _sync = new();

    /// <summary>
    /// Creates a new Steam Prefill API instance
    /// </summary>
    /// <param name="authProvider">Provider for Steam authentication credentials</param>
    /// <param name="progress">Optional progress reporter for status updates</param>
    /// <param name="maxConcurrentRequests">The daemon's request limit, used wherever a caller picks none</param>
    /// <param name="sentLogin">The login LANCache Manager sent for this sign-in, or null to use the saved one</param>
    public SteamPrefillApi(
        ISteamAuthProvider authProvider,
        IPrefillProgress? progress = null,
        Action<Action>? commitCredentials = null,
        TimeProvider? clock = null,
        int maxConcurrentRequests = 128,
        AutoLoginCredentials? sentLogin = null)
    {
        _authProvider = authProvider ?? throw new ArgumentNullException(nameof(authProvider));
        _progress = progress ?? NullProgress.Instance;
        _commitCredentials = commitCredentials;
        _clock = clock ?? TimeProvider.System;
        _maxConcurrentRequests = maxConcurrentRequests;
        _sentLogin = sentLogin;
    }

    /// <summary>
    /// Whether the API is initialized and logged into Steam
    /// </summary>
    public bool IsInitialized
    {
        get
        {
            lock (_sync) return _isInitialized && !_isDisposed && _steamManager?.IsAuthenticated == true;
        }
    }
    internal string? Username => _steamManager?.Username;
    internal DateTime? AuthExpiryUtc => _steamManager?.AuthExpiryUtc;
    internal IncrementalBaselineStore BaselineStore => _steamManager!.BaselineStore;

    /// <summary>
    /// Initializes the API and logs into Steam.
    /// Must be called before any other operations.
    /// </summary>
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        if (_isInitialized)
            return;

        _progress.OnOperationStarted("Initializing Steam connection");
        var timer = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            // Create console adapter that routes through our auth provider
            var consoleAdapter = new ApiConsoleAdapter(_authProvider, _progress);

            // Default to ALL operating systems since Lancache serves clients on any platform
            var downloadArgs = new DownloadArguments
            {
                Force = false,
                TransferSpeedUnit = TransferSpeedUnit.Bits,
                MaxConcurrentRequests = _maxConcurrentRequests,
                OperatingSystems = new List<OperatingSystem> { OperatingSystem.Windows, OperatingSystem.Linux, OperatingSystem.MacOS }
            };

            var manager = new SteamManager(consoleAdapter, downloadArgs, _authProvider, _progress, _commitCredentials, _clock, _sentLogin);
            lock (_sync)
            {
                if (_isDisposed)
                {
                    manager.Dispose();
                    throw new ObjectDisposedException(nameof(SteamPrefillApi));
                }
                _steamManager = manager;
                manager.AuthenticationLost += result => AuthenticationLost?.Invoke(result);
            }

            await _steamManager.InitializeAsync(cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (!_steamManager.IsAuthenticated) throw new SteamConnectionException(SteamFailure.AuthLost);
            _isInitialized = true;

            _progress.OnOperationCompleted("Initializing Steam connection", timer.Elapsed);
            _progress.OnLog(LogLevel.Info, "Successfully logged into Steam");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _progress.OnLog(LogLevel.Info, "Steam initialization canceled");
            throw;
        }
        catch (Exception ex)
        {
            _progress.OnError("Failed to initialize Steam connection", ex);
            throw;
        }
    }

    /// <summary>
    /// Gets all games owned by the logged-in user
    /// </summary>
    public async Task<List<OwnedGame>> GetOwnedGamesAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        _progress.OnOperationStarted("Fetching owned games");
        var timer = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            var apps = await _steamManager!.GetAllAvailableAppsAsync(cancellationToken);
            var result = apps.Select(a => new OwnedGame
            {
                AppId = a.AppId,
                Name = a.Name,
                ReleaseDate = a.ReleaseDate.HasValue ? DateOnly.FromDateTime(a.ReleaseDate.Value) : null
            }).ToList();

            _progress.OnOperationCompleted("Fetching owned games", timer.Elapsed);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _progress.OnLog(LogLevel.Info, "Fetching owned games canceled");
            throw;
        }
        catch (Exception ex)
        {
            _progress.OnError("Failed to fetch owned games", ex);
            throw;
        }
    }

    /// <summary>
    /// Gets the list of previously selected app IDs
    /// </summary>
    public List<uint> GetSelectedApps()
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        // Prefer in-memory cache for daemon mode reliability
        if (_selectedAppsCache != null)
        {
            _progress.OnLog(LogLevel.Info, $"GetSelectedApps: Returning {_selectedAppsCache.Count} cached apps");
            return _selectedAppsCache;
        }

        // Fall back to file-based storage for CLI mode
        var fileApps = _steamManager!.LoadPreviouslySelectedApps();
        _progress.OnLog(LogLevel.Info, $"GetSelectedApps: Loaded {fileApps.Count} apps from file");
        return fileApps;
    }


    /// <summary>
    /// Gets detailed status information for selected apps including download sizes.
    /// Requires login to be completed.
    /// </summary>
    public async Task<SelectedAppsStatus> GetSelectedAppsStatusAsync(
        List<CachedDepotInput>? cachedDepots = null,
        IReadOnlyList<OperatingSystem>? operatingSystems = null,
        CancellationToken cancellationToken = default)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        var appIds = GetSelectedApps();

        if (appIds.Count == 0)
        {
            return new SelectedAppsStatus
            {
                Apps = new List<AppStatus>(),
                TotalDownloadSize = 0,
                Message = "No apps selected"
            };
        }

        try
        {
            var appStatuses = await _steamManager!.GetSelectedAppsStatusAsync(
                appIds,
                cachedDepots,
                operatingSystems,
                cancellationToken);
            var totalSize = appStatuses.Sum(a => a.DownloadSize);
            var totalSizeFormatted = ByteSize.FromBytes(totalSize);

            return new SelectedAppsStatus
            {
                Apps = appStatuses,
                TotalDownloadSize = totalSize,
                Message = $"{appStatuses.Count} apps selected, {totalSizeFormatted.ToDecimalString()} total"
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _progress.OnLog(LogLevel.Info, "Selected apps status request canceled");
            throw;
        }
        catch (Exception ex)
        {
            _progress.OnError("Failed to get selected apps status", ex);
            throw;
        }
    }


    /// <summary>
    /// Checks cache status by comparing cached depot manifests against Steam's current manifests.
    /// This allows accurate detection of which apps are truly up-to-date even when daemon restarts.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1068", Justification = "Preserves existing positional cancellation callers.")]
    public async Task<CacheStatusResult> CheckCacheStatusAsync(
        List<CachedDepotInput> cachedDepots,
        CancellationToken cancellationToken = default,
        List<uint>? appIds = null,
        List<CacheAppScope>? scope = null,
        DateTimeOffset? expiresAtUtc = null,
        int? version = null,
        IReadOnlyList<OperatingSystem>? operatingSystems = null,
        string cacheGeneration = AppConfig.DefaultCacheGeneration)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        try
        {
            return await _steamManager!.CheckCacheStatusAsync(
                cachedDepots,
                cancellationToken,
                appIds,
                scope,
                expiresAtUtc,
                version,
                operatingSystems,
                cacheGeneration);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _progress.OnLog(LogLevel.Info, "Cache status request canceled");
            throw;
        }
        catch (Exception ex)
        {
            _progress.OnError("Failed to check cache status", ex);
            throw;
        }
    }

    /// <summary>
    /// Sets the list of app IDs to prefill
    /// </summary>
    public void SetSelectedApps(IEnumerable<uint> appIds)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        var appIdList = appIds.ToList();

        // Cache in memory for daemon mode reliability
        _selectedAppsCache = appIdList;

        var tuiApps = appIdList.Select(id => new TuiAppInfo(id.ToString(), "")
        {
            IsSelected = true
        }).ToList();

        try
        {
            _steamManager!.SetAppsAsSelected(tuiApps);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The choice is already in memory, so a Config folder that cannot be written must not refuse it.
            _progress.OnLog(LogLevel.Warning, $"Failed to save the selected apps, so they are kept in memory only: {ex.Message}");
        }
        _progress.OnLog(LogLevel.Info, $"Set {tuiApps.Count} apps for prefill (cached in memory)");
    }

    /// <summary>
    /// Populates the internal cache with externally provided cached depot manifest data.
    /// This allows the daemon to know which games are already cached without having downloaded them in this session.
    /// Used by lancache-manager to restore cache state after daemon restart.
    /// Call this BEFORE starting a prefill to ensure cached games are recognized.
    /// </summary>
    /// <param name="cachedDepots">List of cached depot info with depot ID and manifest ID</param>
    public void SetCachedManifests(IEnumerable<(uint DepotId, ulong ManifestId)> cachedDepots)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        var depotList = cachedDepots.ToList();
        _steamManager!.SetCachedManifests(depotList);
        _progress.OnLog(LogLevel.Info, $"Set {depotList.Count} cached depot manifests from lancache-manager");
    }

    /// <summary>
    /// Clears all cached manifests from the internal cache.
    /// This forces all games to be re-evaluated on the next prefill.
    /// Used by lancache-manager when clearing the prefill cache database.
    /// </summary>
    /// <returns>The number of depots that were cleared</returns>
    public int ClearCachedManifests()
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        var count = _steamManager!.ClearCachedManifests();
        _progress.OnLog(LogLevel.Info, $"Cleared {count} cached depot manifests");
        return count;
    }

    /// <summary>
    /// Runs the prefill operation with the specified options
    /// </summary>
    [SuppressMessage("Design", "CA1068", Justification = "Preserves existing positional cancellation callers.")]
    public async Task<PrefillResult> PrefillAsync(
        PrefillOptions? options = null,
        CancellationToken cancellationToken = default,
        IPrefillProgress? progress = null,
        IReadOnlyList<uint>? appIds = null)
    {
        ThrowIfNotInitialized();
        ThrowIfDisposed();

        options ??= new PrefillOptions();

        var output = progress ?? _progress;
        var arguments = PrefillRun.Current.Value?.Arguments ?? new DownloadArguments
        {
            Force = options.Force,
            Mode = options.Mode,
            CacheGeneration = options.CacheGeneration,
            OperatingSystems = options.OperatingSystems.ToList(),
            MaxConcurrentRequests = options.MaxConcurrency ?? _maxConcurrentRequests
        };

        output.OnOperationStarted("Prefill operation");
        var timer = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            await _steamManager!.DownloadMultipleAppsAsync(
                downloadAllOwnedGames: options.DownloadAllOwnedGames,
                prefillRecentGames: options.PrefillRecentGames,
                prefillPopularGames: options.PrefillTopGames,
                prefillRecentlyPurchasedGames: options.PrefillRecentlyPurchased,
                cancellationToken: cancellationToken,
                progress: output,
                appIds: appIds ?? PrefillRun.Current.Value?.Options.AppIds?.Select(uint.Parse).ToArray(),
                arguments: arguments);

            output.OnOperationCompleted("Prefill operation", timer.Elapsed);

            // Return result summary
            return new PrefillResult
            {
                Success = true,
                TotalTime = timer.Elapsed
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.OnLog(LogLevel.Info, "Prefill operation canceled");
            throw;
        }
        catch (Exception ex)
        {
            // Only the message is broadcast to the caller; the exception argument goes to the local log.
            // Without the reason in the message the caller is told the prefill failed and nothing more.
            output.OnError("Prefill operation failed", ex);
            return new PrefillResult
            {
                Success = false,
                ErrorMessage = ex is SteamConnectionException { Failure: not null } ? ex.Message : "The prefill daemon could not complete the request. Try again.",
                ErrorCode = (ex as SteamConnectionException)?.ErrorCode,
                RequiresLogin = (ex as SteamConnectionException)?.RequiresLogin == true,
                Exception = ex,
                TotalTime = timer.Elapsed
            };
        }
    }

    /// <summary>
    /// Disconnects from Steam. Unconditional on _isInitialized: _steamManager (and its
    /// Steam3Session) is constructed synchronously before InitializeAsync's login handshake
    /// completes, so a logout racing a mid-login task must still be able to tear down the live
    /// client even though _isInitialized never flipped true.
    /// </summary>
    public void Shutdown()
    {
        if (_steamManager != null)
        {
            _steamManager.Shutdown();
            _isInitialized = false;
            _progress.OnLog(LogLevel.Info, "Disconnected from Steam");
        }
    }

    /// <summary>
    /// Deletes the manifest cache folder and, when signed in, the in-memory app info with it.
    /// Returns null without deleting anything while a request still reads app info or the folder.
    /// </summary>
    public ClearCacheResult? Clear()
    {
        if (_steamManager != null && _isInitialized)
        {
            var result = _steamManager.ClearCache();
            if (result != null) _progress.OnLog(LogLevel.Info, "Cleared in-memory app info cache");
            return result;
        }
        return ClearCache();
    }

    private static (int FileCount, long TotalBytes)? GetCacheStats()
    {
        var tempDir = new DirectoryInfo(AppConfig.TempDir);
        if (!tempDir.Exists)
            return null;

        // The daemon's own log lives in this folder but is not cache.
        List<FileInfo> tempFiles = tempDir.EnumerateFiles("*.*", SearchOption.AllDirectories)
            .Where(file => file.FullName != FileLogger.LogFilePath)
            .ToList();
        return (tempFiles.Count, tempFiles.Sum(e => e.Length));
    }

    // A test replaces the delete to fail it: the folder is a fixed path, and the daemon runs as root.
    internal static Action<string, bool> DeleteDirectory { get; set; } = Directory.Delete;

    /// <summary>
    /// Clears the temporary cache directory to free up disk space.
    /// This is a static method that doesn't require initialization.
    /// </summary>
    /// <returns>Cache clear result with file count and total size cleared</returns>
    public static ClearCacheResult ClearCache()
    {
        (int FileCount, long TotalBytes)? stats = GetCacheStats();
        if (stats is not { FileCount: > 0 })
        {
            return new ClearCacheResult
            {
                Success = true,
                FileCount = 0,
                BytesCleared = 0,
                Message = "Cache directory is already empty"
            };
        }

        (int fileCount, long totalBytes) = stats.Value;

        try
        {
            try
            {
                DeleteDirectory(AppConfig.TempDir, true);
            }
            // The log goes with the cache. A line logged during the delete writes the log back, and then only the folder
            // itself cannot be removed; every cache file is already gone.
            catch (IOException) when (Directory.EnumerateFileSystemEntries(AppConfig.TempDir).All(entry => entry == FileLogger.LogFilePath))
            {
            }
            // Recreate the temp directory so future operations can use it
            Directory.CreateDirectory(AppConfig.TempDir);
            var clearedSize = ByteSize.FromBytes(totalBytes);
            return new ClearCacheResult
            {
                Success = true,
                FileCount = fileCount,
                BytesCleared = totalBytes,
                Message = $"Cleared {fileCount} files ({clearedSize.ToDecimalString()})"
            };
        }
        catch (Exception ex)
        {
            return new ClearCacheResult
            {
                Success = false,
                FileCount = 0,
                BytesCleared = 0,
                Message = $"Failed to clear cache: {ex.Message}"
            };
        }
    }

    /// <summary>
    /// Gets information about the current cache without clearing it.
    /// </summary>
    public static ClearCacheResult GetCacheInfo()
    {
        (int FileCount, long TotalBytes)? stats = GetCacheStats();
        if (stats == null)
        {
            return new ClearCacheResult
            {
                Success = true,
                FileCount = 0,
                BytesCleared = 0,
                Message = "Cache directory is empty"
            };
        }

        (int fileCount, long totalBytes) = stats.Value;
        var cacheSize = ByteSize.FromBytes(totalBytes);

        return new ClearCacheResult
        {
            Success = true,
            FileCount = fileCount,
            BytesCleared = totalBytes,
            Message = $"Cache contains {fileCount} files ({cacheSize.ToDecimalString()})"
        };
    }

    public void Dispose()
    {
        SteamManager? manager;
        lock (_sync)
        {
            if (_isDisposed) return;
            _isDisposed = true;
            _isInitialized = false;
            manager = _steamManager;
        }
        manager?.Shutdown();
        manager?.Dispose();
    }

    private void ThrowIfNotInitialized()
    {
        if (!IsInitialized)
            throw new SteamConnectionException(SteamFailure.AuthLost);
    }

    private void ThrowIfDisposed()
    {
        if (_isDisposed)
            throw new SteamConnectionException(SteamFailure.AuthLost);
    }
}
