#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// CMS EnvelopedData + ML-KEM (RFC 9629). The .NET KEM recipient path works only
    /// on non-Windows platforms (OpenSSL 3.5+), so this runs in CI on Linux/macOS and
    /// silently skips elsewhere.
    /// </summary>
    public sealed class MlKemEnvelopedCmsTests
    {
        [Fact]
        [Experimental("SYSLIB5006")]
        public void EncryptDecrypt_Should_Roundtrip_OnSupportedPlatforms()
        {
            if (OperatingSystem.IsWindows() || !MLKem.IsSupported)
            {
                return; // KEMRecipientInfo path is non-Windows only
            }

            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var certWithKey = CreateMlKemCertificate(kem);

            var cms = new MlKemEnvelopedCms();
            var plaintext = Encoding.UTF8.GetBytes("CMS enveloped data for an ML-KEM recipient");

            var enveloped = cms.Encrypt(certWithKey, plaintext);
            var decrypted = cms.Decrypt(enveloped, certWithKey);

            Assert.Equal(plaintext, decrypted);
        }

        /// <summary>
        /// ML-KEM cannot self-sign (a KEM has no signature operation), so the
        /// certificate is issued by a throwaway RSA CA and then paired with the
        /// ML-KEM private key.
        /// </summary>
        [Experimental("SYSLIB5006")]
        private static X509Certificate2 CreateMlKemCertificate(MLKem kem)
        {
            using var issuerKey = RSA.Create(2048);

            var issuerRequest = new CertificateRequest(
                "CN=Heimdall Test CA", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var issuerCertificate = issuerRequest.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(kem.ExportSubjectPublicKeyInfo(), out _);

            var request = new CertificateRequest(
                new X500DistinguishedName("CN=Heimdall ML-KEM Recipient"), publicKey, HashAlgorithmName.SHA256);

            // the issuer key algorithm (RSA) differs from the request's (ML-KEM),
            // so the explicit X509SignatureGenerator overload is required
            using var certificate = request.Create(
                issuerCertificate.SubjectName,
                X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1),
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddDays(1),
                RandomNumberGenerator.GetBytes(16));

            return certificate.CopyWithPrivateKey(kem);
        }
    }
}
#endif
