#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.Exceptions;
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

        // the content encryption algorithm is part of the format: pin it, so neither an edit nor a new runtime default moves it
        [Fact]
        [Experimental("SYSLIB5006")]
        public void Encrypt_Should_UseAes256Cbc_OnSupportedPlatforms()
        {
            if (OperatingSystem.IsWindows() || !MLKem.IsSupported)
            {
                return; // KEMRecipientInfo path is non-Windows only
            }

            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var certWithKey = CreateMlKemCertificate(kem);

            var decoded = new EnvelopedCms();

            decoded.Decode(new MlKemEnvelopedCms().Encrypt(certWithKey, new byte[42]));

            Assert.Equal("2.16.840.1.101.3.4.1.42", decoded.ContentEncryptionAlgorithm.Oid.Value);
        }

        // EnvelopedData is not authenticated. This test documents the limit stated on the class, so that nobody
        // mistakes the envelope for integrity protection: a modified envelope decrypts, without an error, to other data.
        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_NotDetectAModifiedEnvelope_OnSupportedPlatforms()
        {
            if (OperatingSystem.IsWindows() || !MLKem.IsSupported)
            {
                return; // KEMRecipientInfo path is non-Windows only
            }

            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var certWithKey = CreateMlKemCertificate(kem);

            var cms = new MlKemEnvelopedCms();
            var plaintext = new byte[42]; // three AES blocks once padded
            var enveloped = cms.Encrypt(certWithKey, plaintext);

            // the encrypted content is the last element: [0] IMPLICIT OCTET STRING of 48 bytes
            Assert.Equal(0x80, enveloped[^50]);
            Assert.Equal(48, enveloped[^49]);

            enveloped[^48] ^= 0x01; // first ciphertext block: garbles block 1, flips a bit in block 2, leaves the padding alone

            var decrypted = cms.Decrypt(enveloped, certWithKey);

            Assert.Equal(plaintext.Length, decrypted.Length);
            Assert.NotEqual(plaintext, decrypted);
        }

        // The class must use the key of the certificate it is given, and no other key. Before 11.3.0 it gave the certificate
        // to EnvelopedCms as an "extra store"; EnvelopedCms then decrypts for whatever recipient it finds a key for, in that
        // collection and in the certificate stores of the user and of the machine. So the "ML-KEM" class decrypted an RSA
        // key-transport envelope, and a sender could have any private key of the host used by naming its certificate.
        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_RefuseAnEnvelopeThatHasNoMlKemRecipient()
        {
            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=Heimdall RSA Recipient", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            using var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), password: null);

            var plaintext = Encoding.UTF8.GetBytes("for the RSA key of this host");
            var envelope = new EnvelopedCms(new ContentInfo(plaintext));

            envelope.Encrypt(new CmsRecipient(certificate));

            var encoded = envelope.Encode();

            // control: the envelope is sound, and the platform decrypts it with this certificate
            var control = new EnvelopedCms();

            control.Decode(encoded);
            control.Decrypt(new X509Certificate2Collection(certificate));

            Assert.Equal(plaintext, control.ContentInfo.Content);

            Assert.ThrowsAny<CryptographicException>(() => new MlKemEnvelopedCms().Decrypt(encoded, certificate));
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_ValidateArguments()
        {
            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=Heimdall RSA Recipient", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            Assert.Throws<ArgumentNullException>(() => new MlKemEnvelopedCms().Decrypt(null!, certificate));
            Assert.Throws<ArgumentNullException>(() => new MlKemEnvelopedCms().Decrypt([0x30, 0x00], null!));
            Assert.ThrowsAny<CryptographicException>(() => new MlKemEnvelopedCms().Decrypt([0x30, 0x00], certificate));
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_RefuseAnEnvelopeForAnotherMlKemCertificate_OnSupportedPlatforms()
        {
            if (OperatingSystem.IsWindows() || !MLKem.IsSupported)
            {
                return; // KEMRecipientInfo path is non-Windows only
            }

            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var other = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var recipient = CreateMlKemCertificate(kem);
            using var bystander = CreateMlKemCertificate(other);

            var cms = new MlKemEnvelopedCms();
            var enveloped = cms.Encrypt(recipient, new byte[42]);

            Assert.Throws<InvalidCiphertextException>(() => cms.Decrypt(enveloped, bystander));
            Assert.Equal(new byte[42], cms.Decrypt(enveloped, recipient));
        }

        // An envelope with a recipient of another kind next to the ML-KEM recipient: the class reads it with the key of the
        // named ML-KEM certificate and with no other.
        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_ReadAnEnvelopeWithSeveralRecipients_OnlyForItsOwnCertificate_OnSupportedPlatforms()
        {
            if (OperatingSystem.IsWindows() || !MLKem.IsSupported)
            {
                return; // KEMRecipientInfo path is non-Windows only
            }

            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var other = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var recipient = CreateMlKemCertificate(kem);
            using var bystander = CreateMlKemCertificate(other);
            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=Key transport", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var keyTransport = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            var plaintext = Encoding.UTF8.GetBytes("for two recipients");
            var envelope = new EnvelopedCms(new ContentInfo(plaintext), new AlgorithmIdentifier(new Oid("2.16.840.1.101.3.4.1.42")));

            envelope.Encrypt(new CmsRecipientCollection
            {
                new CmsRecipient(keyTransport),
                CmsRecipient.CreateForKeyEncapsulation(recipient, default)
            });

            var encoded = envelope.Encode();
            var cms = new MlKemEnvelopedCms();

            Assert.Equal(plaintext, cms.Decrypt(encoded, recipient));
            Assert.Throws<InvalidCiphertextException>(() => cms.Decrypt(encoded, bystander));
            Assert.ThrowsAny<CryptographicException>(() => cms.Decrypt(encoded, keyTransport));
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
