namespace SteamPrefill.Handlers.Steam
{
    public sealed class LicenseManager
    {
        private readonly Steam3Session _session;
        private readonly Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> _requestProductsAsync;
        private readonly object _sync = new();

        /// <summary>
        /// Contains the purchase date for an app.  Key is the appId and the value is when it was purchased.
        /// </summary>
        private Dictionary<uint, DateTime> _appPurchaseTimeLookup = new Dictionary<uint, DateTime>();

        internal UserLicenses _userLicenses = new UserLicenses();

        public List<uint> AllOwnedAppIds { get { lock (_sync) return _userLicenses.OwnedAppIds.ToList(); } }

        /// <summary>
        /// True while an app that seems not owned can belong to a package Steam sent no details for.
        /// </summary>
        internal bool HasUnansweredPackages { get { lock (_sync) return _userLicenses.HasUnansweredPackages; } }

        public LicenseManager(SteamApps steamAppsApi, Steam3Session session = null)
            : this(session, packageRequests =>
            {
                AsyncJobMultiple<PICSProductInfoCallback> job = steamAppsApi.PICSGetProductInfo(new List<PICSRequest>(), packageRequests);
                Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet> task = job.ToTask();
                SteamPrefill.Handlers.AppInfoHandler.LimitJobTimeout(job, task);
                return task;
            })
        {
        }

        internal LicenseManager(
            Steam3Session session,
            Func<List<PICSRequest>, Task<AsyncJobMultiple<PICSProductInfoCallback>.ResultSet>> requestProductsAsync)
        {
            _session = session;
            _requestProductsAsync = requestProductsAsync;
        }

        /// <summary>
        /// Checks against the list of currently owned apps to determine if the user is able to download this app.
        /// </summary>
        /// <param name="appid">ID of the application to check for access</param>
        /// <returns>True if the user has access to the app</returns>
        public bool AccountHasAppAccess(uint appid)
        {
            lock (_sync) return _userLicenses.OwnedAppIds.Contains(appid);
        }

        /// <summary>
        /// Checks against the list of currently owned depots + apps to determine if the user is able to download this depot.
        /// There are 3 cases that a depot is considered owned :
        /// - If a user owns an App, and the Package that grants the App ownership also grants ownership to the App's depots, then the user owns the depot.
        /// - If the user owns an App with DLC, and the App owns the depot + a Package grants ownership of the depot, then the user owns the depot.
        /// - If the user owns an App with DLC but DLC App has no depots of its own. And instead the App owns a depot with the same Id as the DLC App,
        ///     then the user owns the depot.  Example DLC AppId : 1962660 - DepotId : 1962660
        ///
        /// For official documentation on how this works, see : https://partner.steamgames.com/doc/store/application/dlc
        /// </summary>
        /// <param name="depotId">Id of the depot to check for access</param>
        /// <returns>True if the user has access to the depot</returns>
        public bool AccountHasDepotAccess(uint depotId)
        {
            lock (_sync) return _userLicenses.OwnedDepotIds.Contains(depotId) || _userLicenses.OwnedAppIds.Contains(depotId);
        }

        [SuppressMessage("Naming", "VSTHRD200", Justification = "Retains the established method name.")]
        public async Task LoadPackageInfo(IReadOnlyCollection<LicenseListCallback.License> licenseList, Func<bool> isCurrent)
        {
            var licenses = new UserLicenses();
            var purchaseTimes = new Dictionary<uint, DateTime>();

            // Filters out licenses that are subscription based, and have expired, like EA Play for example.
            // The account will continue to "own" the packages, and will be unable to download their apps, so they must be filtered out here.
            var nonExpiredLicenses = licenseList.Where(e => !e.LicenseFlags.HasFlag(ELicenseFlags.Expired)).ToList();

            // Some packages require an access token in order to request their apps/depot list
            var packageRequests = nonExpiredLicenses.Select(e => new PICSRequest(e.PackageID, e.AccessToken)).ToList();

            AsyncJobMultiple<PICSProductInfoCallback>.ResultSet jobResult = await _session.SendTimedAsync(() => _requestProductsAsync(packageRequests), SteamPrefill.Handlers.AppInfoHandler.MetadataRequestTimeout, _session.AuthLostToken);
            if (!jobResult.Complete)
            {
                throw new SteamConnectionException(SteamFailure.GameDetailsUnavailable);
            }

            List<PICSProductInfoCallback> answers = jobResult.Results.ToList();
            List<PICSRequest> unanswered = FindUnanswered(packageRequests, answers);
            if (unanswered.Any())
            {
                try
                {
                    AsyncJobMultiple<PICSProductInfoCallback>.ResultSet secondResult = await _session.SendTimedAsync(() => _requestProductsAsync(unanswered), SteamPrefill.Handlers.AppInfoHandler.MetadataRequestTimeout, _session.AuthLostToken);
                    if (secondResult.Complete)
                    {
                        answers.AddRange(secondResult.Results);
                    }
                }
                // The packages that came are enough to go on with, unless the sign-in is lost.
                catch (Exception e) when (e is AsyncJobFailedException or TimeoutException ||
                                          e is OperationCanceledException && !_session.AuthLostToken.IsCancellationRequested)
                {
                    FileLogger.LogException("Steam did not answer the second question for the packages it left out", e);
                }
                unanswered = FindUnanswered(unanswered, answers);
            }
            if (unanswered.Any())
            {
                licenses.HasUnansweredPackages = true;
                _session._ansiConsole.LogMarkupLine($"Steam sent no details for these packages, so their games are missing: {string.Join(", ", unanswered.Select(e => e.ID).Distinct())}");
            }

            List<Package> packageInfos = answers.SelectMany(e => e.Packages.Values)
                                                .Where(HasText)
                                                .Select(e => new Package(e.KeyValues))
                                                .OrderBy(e => e.Id)
                                                .ToList();

            // Processing the results
            var licenseDateLookup = nonExpiredLicenses.GroupBy(e => e.PackageID)
                                                      // It's possible to have more than one license for a game if you have a family share.  Picking the most recently purchased one.
                                                      .Select(e => e.OrderByDescending(e2 => e2.TimeCreated).Select(e2 => e2).First())
                                                      .ToDictionary(e => e.PackageID, e => e.TimeCreated);
            foreach (var package in packageInfos)
            {
                // Removing any free weekends that are no longer active, unless a license for the package was created after it ended.
                if (package.IsFreeWeekend && package.FreeWeekendHasExpired && licenseDateLookup[package.Id] <= package.FreeWeekendExpiryTimeUtc)
                {
                    continue;
                }

                licenses.OwnedAppIds.AddRange(package.AppIds);
                licenses.OwnedDepotIds.AddRange(package.DepotIds);

                // Building out the AppID to purchase date lookup.
                foreach (var appId in package.AppIds)
                {
                    if (!purchaseTimes.ContainsKey(appId))
                    {
                        purchaseTimes.Add(appId, licenseDateLookup[package.Id]);
                    }
                }
            }

            licenses.OwnedPackageIds.AddRange(packageInfos.Select(e => e.Id).ToList());
            _session.WhileAuthenticated(() =>
            {
                lock (_sync)
                {
                    if (!isCurrent()) return;
                    _userLicenses = licenses;
                    _appPurchaseTimeLookup = purchaseTimes;
                }
            }, _session.AuthLostToken);
        }

        /// <summary>
        /// Finds the packages Steam left out of its answers.  A package it names as unknown, or refuses to describe without
        /// a token, is answered, because a second question gets the same answer.
        /// </summary>
        private static List<PICSRequest> FindUnanswered(List<PICSRequest> asked, List<PICSProductInfoCallback> answers)
        {
            HashSet<uint> answered = answers.SelectMany(e => e.Packages.Values)
                                            .Where(e => e.MissingToken || HasText(e))
                                            .Select(e => e.ID)
                                            .Concat(answers.SelectMany(e => e.UnknownPackages))
                                            .ToHashSet();
            return asked.Where(e => !answered.Contains(e.ID)).ToList();
        }

        // Steam can send a package without its text.  The text has the number of the package as its name.
        private static bool HasText(PICSProductInfoCallback.PICSProductInfo package) => uint.TryParse(package.KeyValues.Name, out _);

        /// <summary>
        /// Gets a list of AppIDs for packages that were purchased/activated within the specified duration.
        /// </summary>
        /// <param name="recentDays">How recent the apps should have been purchased.  Ex, 14 will include any games purchased in the last two weeks.</param>
        /// <returns>A list of recently purchased AppIDs.</returns>
        public List<uint> GetRecentlyPurchasedAppIds(int recentDays)
        {
            var cutoffDate = DateTime.UtcNow.Subtract(TimeSpan.FromDays(recentDays));

            lock (_sync) return _appPurchaseTimeLookup.ToList()
                                         .Where(e => e.Value >= cutoffDate)
                                         .Select(e => e.Key)
                                         .ToList();
        }

        /// <returns>Null for an app the newest license list gives no date for.</returns>
        public DateTime? GetPurchaseDateForApp(uint appId)
        {
            lock (_sync) return _appPurchaseTimeLookup.TryGetValue(appId, out DateTime purchased) ? purchased : null;
        }
    }

}
