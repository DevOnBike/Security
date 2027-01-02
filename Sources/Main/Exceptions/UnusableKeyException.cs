using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// A key of the caller cannot do the operation: the certificate for an ML-KEM envelope has no ML-KEM private key, a private key
    /// is larger than 64 KB when it is exported for Bouncy Castle, or a key derivation function of the caller gives a key of
    /// another length than it was asked for.
    /// <para>It is a <see cref="CryptographicException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class UnusableKeyException : CryptographicException
    {
        private UnusableKeyException(string message) : base(message)
        {
        }

        internal static UnusableKeyException NoMlKemPrivateKey()
        {
            return new("The given certificate has no ML-KEM private key.");
        }

        internal static UnusableKeyException TooLargeToExport()
        {
            return new("The private key is too large to export.");
        }

        internal static void ThrowIfOtherLength([DoesNotReturnIf(true)] bool other)
        {
            if (other)
            {
                throw new UnusableKeyException("The key derivation function returned a key of another length than it was asked for.");
            }
        }
    }
}
