using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The private key of the signer: from <see cref="PdfSigningOptions.PrivateKey"/> when the caller gave it there, and
    /// from the certificate otherwise.
    /// </summary>
    /// <remarks>
    /// Do not join the secret and the certificate with <c>CopyWithPrivateKey</c>: on Windows and on Linux that call
    /// leaves the private key in ordinary memory, and a later dump holds it. The import here leaves no copy of an RSA key
    /// on Windows; on Linux, OpenSSL releases memory with the key in it. Measured on 2027-01-02; the systems, the
    /// versions and the numbers are in <c>Primitives/README.md</c>.
    /// </remarks>
    internal static class CertificateKey
    {
        /// <summary>The RSA key, or null when the certificate has a key of another type. The caller disposes it.</summary>
        public static RSA? Rsa(PdfSigningOptions options)
        {
            if (options.PrivateKey is not { } secret)
            {
                return options.Certificate.GetRSAPrivateKey();
            }

            using var publicKey = options.Certificate.GetRSAPublicKey();

            return publicKey is null ? null : Import(RSA.Create(), secret, publicKey);
        }

        /// <summary>The EC key, or null when the certificate has a key of another type. The caller disposes it.</summary>
        public static ECDsa? Ecdsa(PdfSigningOptions options)
        {
            if (options.PrivateKey is not { } secret)
            {
                return options.Certificate.GetECDsaPrivateKey();
            }

            using var publicKey = options.Certificate.GetECDsaPublicKey();

            return publicKey is null ? null : Import(ECDsa.Create(), secret, publicKey);
        }

        private static T Import<T>(T key, ISecret secret, AsymmetricAlgorithm publicKey) where T : AsymmetricAlgorithm
        {
            try
            {
                using (var pkcs8 = SafeByteArray.Create(secret.Length))
                {
                    secret.Fill(pkcs8);

                    Read(key, pkcs8.ReadOnlySpan);
                }

                // without this a wrong key gives a document whose signature nobody can verify
                if (!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey.ExportSubjectPublicKeyInfo()))
                {
                    throw new ArgumentException(
                        "The private key is not the key of the signing certificate. An EC key must name its curve as the certificate does.",
                        nameof(PdfSigningOptions.PrivateKey));
                }

                return key;
            }
            catch
            {
                key.Dispose();

                throw;
            }
        }

        private static void Read(AsymmetricAlgorithm key, ReadOnlySpan<byte> pkcs8)
        {
            try
            {
                key.ImportPkcs8PrivateKey(pkcs8, out _);
            }
            catch (CryptographicException exception)
            {
                throw new ArgumentException(
                    "The private key is not an unencrypted PKCS#8 private key (DER) of the type that the signing certificate has.",
                    nameof(PdfSigningOptions.PrivateKey), exception);
            }
        }
    }
}
