using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The system on which the process runs does not have an algorithm that the operation needs.
    /// <para>It is a <see cref="PlatformNotSupportedException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class UnsupportedPlatformException : PlatformNotSupportedException
    {
        private UnsupportedPlatformException(string message) : base(message)
        {
        }

        internal static void ThrowIfNoAesGcm()
        {
            if (!AesGcm.IsSupported)
            {
                throw new UnsupportedPlatformException("This platform has no AES-GCM, which the vault encrypts its secrets with.");
            }
        }
    }
}
