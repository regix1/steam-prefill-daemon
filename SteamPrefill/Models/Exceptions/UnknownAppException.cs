namespace SteamPrefill.Models.Exceptions
{
    /// <summary>
    /// Steam answered a details request completely and left this app out of the answer.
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

        public UnknownAppException(uint appId) : base($"Steam does not know app {appId}.")
        {
        }
    }
}
