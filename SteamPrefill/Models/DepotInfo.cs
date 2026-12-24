namespace SteamPrefill.Models
{
    public sealed class DepotInfo
    {
        public uint DepotId { get; init; }
        public string Name { get; }

        public ulong? ManifestId { get; set; }
        public bool HasExplicitlyEmptyPublicManifest { get; }

        public string ManifestFileName => $"{AppConfig.TempDir}/{SourceAppId}_{ManifestRequestAppId}_{DepotId}_{ManifestId}.bin";

        /// <summary>
        /// The app whose PICS record contained this depot.
        /// </summary>
        public uint SourceAppId { get; private set; }

        /// <summary>
        /// AppID Steam expects when requesting metadata and manifest authorization.
        /// This is the app whose PICS record supplied the depot unless depotfromapp points to another usable app.
        /// </summary>
        public uint ManifestRequestAppId
        {
            get
            {
                if (DepotFromApp is uint fromApp && fromApp != DepotId && fromApp != DlcAppId)
                {
                    return fromApp;
                }
                return SourceAppId;
            }
        }

        /// <summary>
        /// App the account must own to access this depot.
        /// </summary>
        public uint LicenseAppId => DlcAppId ?? ManifestRequestAppId;

        /// <summary>
        /// Determines if a depot is a "linked" depot.  If the current depot is linked, it won't actually have a manifest to download under the current app.
        /// Instead, the depot will need to be downloaded from the linked app.
        /// </summary>
        public uint? DepotFromApp { get; }
        public uint? DlcAppId { get; private set; }
        public uint? ParentAppId { get; private set; }

        // If there is no manifest we can't download this depot, and if there is no valid shared depot then
        // we can't look up a related manifest we could use. Some DLC depots incorrectly link to themselves.
        public bool IsInvalidDepot =>
            HasExplicitlyEmptyPublicManifest ||
            (ManifestId == null && (DepotFromApp == null || DepotFromApp.Value == DepotId));

        public List<OperatingSystem> SupportedOperatingSystems { get; init; } = new List<OperatingSystem>();
        public Architecture Architecture { get; init; }
        public List<Language> Languages { get; init; }
        public bool? LowViolence { get; init; }

        /// <summary>
        /// Steam limits this depot to operating systems or languages, and none of the names it gives is known here.
        /// The matching list is then empty, which on its own would mean "for everyone".
        /// </summary>
        public bool HasOnlyUnknownTargets { get; }

        public DepotInfo(KeyValue rootKey, uint appId)
        {
            DepotId = uint.Parse(rootKey.Name);
            Name = rootKey["name"].Value;
            SourceAppId = appId;

            var publicManifest = rootKey["manifests"]["public"];
            ManifestId = publicManifest["gid"].AsUnsignedLongNullable();
            // Legacy key where the manifest id was previously stored.  Not all depots have migrated to the new "gid" key, so this is still necessary.
            if (ManifestId == null)
            {
                ManifestId = publicManifest.AsUnsignedLongNullable();
            }
            var manifestSize = publicManifest["size"].AsUnsignedLongNullable();
            var manifestDownloadSize = publicManifest["download"].AsUnsignedLongNullable();
            HasExplicitlyEmptyPublicManifest =
                ManifestId.HasValue &&
                manifestSize == 0 &&
                manifestDownloadSize == 0;

            DepotFromApp = rootKey["depotfromapp"].AsUnsignedIntNullable();
            DlcAppId = rootKey["dlcappid"].AsUnsignedIntNullable();

            // Config Section.  Steam adds systems and languages over time, so a name that isn't known is left out.
            List<string> systemNames = rootKey["config"]["oslist"].SplitCommaDelimited();
            SupportedOperatingSystems = systemNames.Select(e => OperatingSystem.TryFromValue(e, out OperatingSystem known) ? known : null)
                                                   .Where(e => e != null)
                                                   .ToList();

            Architecture.TryFromValue(rootKey["config"]["osarch"].ToLowerCaseString(), out var appType);
            Architecture = appType;

            List<string> languageNames = rootKey["config"]["language"].SplitCommaDelimited();
            Languages = languageNames.Select(e => Language.TryFromValue(e, out Language known) ? known : null)
                                     .Where(e => e != null)
                                     .ToList();

            HasOnlyUnknownTargets = (systemNames.Any() && SupportedOperatingSystems.Empty())
                                    || (languageNames.Any() && Languages.Empty());

            if (rootKey["config"]["lowviolence"].Value is "1")
            {
                LowViolence = true;
            }
        }

        internal DepotInfo(DepotInfo source)
        {
            DepotId = source.DepotId;
            Name = source.Name;
            ManifestId = source.ManifestId;
            HasExplicitlyEmptyPublicManifest = source.HasExplicitlyEmptyPublicManifest;
            SourceAppId = source.SourceAppId;
            DepotFromApp = source.DepotFromApp;
            DlcAppId = source.DlcAppId;
            ParentAppId = source.ParentAppId;
            SupportedOperatingSystems = source.SupportedOperatingSystems.ToList();
            Architecture = source.Architecture;
            Languages = source.Languages.ToList();
            HasOnlyUnknownTargets = source.HasOnlyUnknownTargets;
            LowViolence = source.LowViolence;
        }

        /// <summary>
        /// Attaches a DLC depot to the game being processed without changing its Steam manifest context.
        /// The DLC source AppID remains both the manifest request context and entitlement check.
        /// </summary>
        public void AttachToParentApp(uint parentAppId, uint dlcAppId)
        {
            ParentAppId = parentAppId;
            DlcAppId ??= dlcAppId;
        }

        public override string ToString()
        {
            return $"{DepotId} - {Name}";
        }
    }
}
