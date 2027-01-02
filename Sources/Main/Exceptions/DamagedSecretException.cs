using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The record of a sealed secret, or the master key of its vault, was changed in the memory of the process. The secret is
    /// lost; no wrong bytes are given.
    /// <para>It is a <see cref="CryptographicException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class DamagedSecretException : CryptographicException
    {
        private DamagedSecretException(string message, Exception cause) : base(message, cause)
        {
        }

        internal static DamagedSecretException RecordOrMasterKey(Exception cause)
        {
            return new("The sealed secret, or the master key of its vault, is damaged.", cause);
        }
    }
}
