using DevOnBike.Heimdall.PdfSigning;
using Org.BouncyCastle.Crypto;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// This library does not support the algorithm, or the type of the key, for the operation. Another system does not change
    /// that; compare <see cref="UnsupportedPlatformException"/>.
    /// <para>It is a <see cref="NotSupportedException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class UnsupportedAlgorithmException : NotSupportedException
    {
        private UnsupportedAlgorithmException(string message) : base(message)
        {
        }

        internal static UnsupportedAlgorithmException SigningCertificateKey()
        {
            return new("Only RSA and ECDSA signing certificates are supported.");
        }

        internal static UnsupportedAlgorithmException HashOfSigningCertificate(string oid)
        {
            return new($"signingCertificateV2 uses the unsupported hash {oid}");
        }

        internal static UnsupportedAlgorithmException PasswordHash(string? name)
        {
            return new($"No PHC identifier for {name}.");
        }

        internal static UnsupportedAlgorithmException ClassicalKey(AsymmetricKeyParameter key)
        {
            return new($"Unsupported classical key type: {key.GetType().Name}. Use an EC or X25519 key.");
        }

        internal static UnsupportedAlgorithmException PfxProtection(string oid)
        {
            return new($"The PFX file uses a form of protection that is not supported: {LibraryText.OneLine(oid)}.");
        }

        internal static UnsupportedAlgorithmException PfxEncryption(string oid)
        {
            return new($"The PFX file uses an encryption algorithm that is not supported: {LibraryText.OneLine(oid)}.");
        }

        internal static UnsupportedAlgorithmException PfxHash(string oid)
        {
            return new($"The PFX file uses a hash algorithm that is not supported: {LibraryText.OneLine(oid)}.");
        }
    }
}
