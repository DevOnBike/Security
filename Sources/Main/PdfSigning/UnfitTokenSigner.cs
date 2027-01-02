using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The signer of a time-stamp token whose key is refused before a library verifies with it
    /// (<see cref="PublicKeyBounds.UnfitSignerOf"/>), with what a report about that token needs.
    /// </summary>
    internal sealed class UnfitTokenSigner
    {
        public UnfitTokenSigner(string error, X509Certificate2 certificate, X509Certificate2Collection certificates, DateTimeOffset time)
        {
            Error = error;
            Certificate = certificate;
            Certificates = certificates;
            Time = time;
        }

        /// <summary>Why the key is refused. Never null.</summary>
        public string Error { get; }

        /// <summary>The certificate that the signer names.</summary>
        public X509Certificate2 Certificate { get; }

        /// <summary>The certificates that the token carries.</summary>
        public X509Certificate2Collection Certificates { get; }

        /// <summary>The time that the token states; the default value when it cannot be read.</summary>
        public DateTimeOffset Time { get; }
    }
}
