namespace SteamPrefill.Models.Exceptions
{
    /// <summary>
    /// Steam answered a details request completely, and the answer left this app out or named it without its details.
    /// </summary>
    public sealed class UnknownAppException : Exception
    {
        public UnknownAppException()
        {
        }

        public UnknownAppException(string message) : base(message)
        {
        }

        public UnknownAppException(string message, Exception innerException) : base(message, innerException)
        {
        }

        public UnknownAppException(uint appId) : base($"Steam sent no details for app {appId}.")
        {
        }
    }
}
