namespace SteamPrefill.Models.Exceptions
{
    /// <summary>
    /// The saved login, or the key it is encrypted with, is there and could not be read.  Keeps the message of the first error.
    /// </summary>
    [SuppressMessage("Design", "CA1032", Justification = "It always holds the error of the refused read.")]
    [SuppressMessage("Design", "CA1064", Justification = "Only the failed sign-in of this daemon reads it.")]
    internal sealed class LoginFileUnreadableException(Exception failure) : Exception(failure.Message, failure)
    {
        internal const string ReasonCode = "login-file-unreadable";
    }
}
