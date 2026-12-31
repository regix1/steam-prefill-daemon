namespace SteamPrefill.Settings
{
    /// <summary>
    /// Small text files the daemon needs whole at its next start.
    /// </summary>
    internal static class OwnerOnlyFile
    {
        /// <summary>
        /// Puts a new file, which only its owner can read, in the place of the old one.  The text is on disk before
        /// the move, so a stop at any step leaves the old file or the new one, never an empty or cut-off one.
        /// </summary>
        /// <param name="path">The file to replace, or to create.</param>
        /// <param name="content">The whole new text.</param>
        /// <param name="mayReplace">
        /// Asked directly before the move, when nothing slow is left to do. The old file stays when it says no.
        /// </param>
        /// <returns>True when the new file is in place.</returns>
        internal static bool Replace(string path, string content, Func<bool> mayReplace = null)
        {
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    TokenStorageEncryption.SetRestrictivePermissions(temporary);
                    stream.Write(System.Text.Encoding.UTF8.GetBytes(content));
                    stream.Flush(true);
                }
                if (mayReplace?.Invoke() == false)
                {
                    return false;
                }
                File.Move(temporary, path, true);
                return true;
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }
    }
}
