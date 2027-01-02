using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>What a PFX file holds: one certificate with its private key, and the other certificates. Dispose it when the key is not needed any more.</summary>
    public sealed class PfxContents : IDisposable
    {
        internal PfxContents(X509Certificate2 certificate, SealedSecret privateKey, X509Certificate2Collection additionalCertificates)
        {
            Certificate = certificate;
            PrivateKey = privateKey;
            AdditionalCertificates = additionalCertificates;
        }

        /// <summary>
        /// The certificate of the private key: the public part only, so <see cref="X509Certificate2.HasPrivateKey"/> is false.
        /// The library does not check its chain or its validity, and the file alone is no proof that <see cref="PrivateKey"/> is its
        /// private key; see the remarks of <see cref="Abstractions.IPfxReader"/>.
        /// </summary>
        public X509Certificate2 Certificate { get; }

        /// <summary>
        /// The private key in the vault that the caller gave: an unencrypted PKCS #8 PrivateKeyInfo, the form that
        /// <see cref="PdfSigning.PdfSigningOptions.PrivateKey"/> and the signers of this library take.
        /// </summary>
        public SealedSecret PrivateKey { get; }

        /// <summary>The other certificates of the file, in its order: often the issuers of <see cref="Certificate"/>. Their trust is not checked.</summary>
        public X509Certificate2Collection AdditionalCertificates { get; }

        /// <summary>Disposes the certificates and the sealed key. The vault stays open.</summary>
        public void Dispose()
        {
            PrivateKey.Dispose();
            Certificate.Dispose();

            foreach (var certificate in AdditionalCertificates)
            {
                certificate.Dispose();
            }
        }
    }
}
