using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests for ML-DSA (FIPS 204) key generation and signing through the library's
    /// own abstractions. These cover two past regressions: key generation used to cast
    /// ML-DSA keys to ML-KEM parameter types (InvalidCastException), and signature
    /// verification used to ignore the message and expect a private key.
    /// </summary>
    public sealed class MlDsaTests
    {
        [Fact]
        public void GenerateKeyPair_Should_ReturnMlDsaKeys()
        {
            var generator = new MlDsaKeysGenerator();

            var keyPair = generator.GenerateKeyPair();

            Assert.NotNull(keyPair);
            Assert.NotNull(keyPair.Public?.Content);
            Assert.NotNull(keyPair.Private?.Content);
            Assert.NotEmpty(keyPair.Public.Content);
            Assert.NotEmpty(keyPair.Private.Content);
        }

        [Fact]
        public void SignThenVerify_Should_Succeed()
        {
            var generator = new MlDsaKeysGenerator();
            var keyPair = generator.GenerateKeyPair();
            var signer = new MlDsaSigner();
            var data = Encoding.UTF8.GetBytes("message to be signed with ML-DSA-87");

            var signature = signer.CreateSignature(data, keyPair);
            var isValid = signer.VerifySignature(data, signature, keyPair);

            Assert.True(isValid);
        }

        [Fact]
        public void Verify_Should_Fail_ForTamperedData()
        {
            var generator = new MlDsaKeysGenerator();
            var keyPair = generator.GenerateKeyPair();
            var signer = new MlDsaSigner();
            var data = Encoding.UTF8.GetBytes("original message");

            var signature = signer.CreateSignature(data, keyPair);

            var tampered = Encoding.UTF8.GetBytes("tampered message");

            Assert.False(signer.VerifySignature(tampered, signature, keyPair));
        }

        [Fact]
        public void Verify_Should_Fail_ForWrongKey()
        {
            var generator = new MlDsaKeysGenerator();
            var keyPair = generator.GenerateKeyPair();
            var otherKeyPair = generator.GenerateKeyPair();
            var signer = new MlDsaSigner();
            var data = Encoding.UTF8.GetBytes("message signed with one key");

            var signature = signer.CreateSignature(data, keyPair);

            Assert.False(signer.VerifySignature(data, signature, otherKeyPair));
        }

        [Fact]
        [System.Diagnostics.CodeAnalysis.Experimental("SYSLIB5006")]
        public void MicrosoftSigner_SignThenVerify_Should_Succeed_WhenPlatformSupportsIt()
        {
            if (!System.Security.Cryptography.MLDsa.IsSupported)
            {
                return; // platform without ML-DSA support: nothing to test
            }

            using var key = System.Security.Cryptography.MLDsa.GenerateKey(
                System.Security.Cryptography.MLDsaAlgorithm.MLDsa87);

            var signer = new MicrosoftMlDsaSigner();
            var data = Encoding.UTF8.GetBytes("message for the platform-native ML-DSA");

            var signature = signer.CreateSignature(data, key.ExportPkcs8PrivateKey());

            Assert.True(signer.VerifySignature(data, signature, key.ExportSubjectPublicKeyInfo()));
            Assert.False(signer.VerifySignature(Encoding.UTF8.GetBytes("other"), signature, key.ExportSubjectPublicKeyInfo()));
        }

        [Fact]
        public void Verify_Should_Fail_ForTamperedSignature()
        {
            var generator = new MlDsaKeysGenerator();
            var keyPair = generator.GenerateKeyPair();
            var signer = new MlDsaSigner();
            var data = Encoding.UTF8.GetBytes("message");

            var signature = signer.CreateSignature(data, keyPair);
            signature[0] ^= 0xFF;

            Assert.False(signer.VerifySignature(data, signature, keyPair));
        }
    }
}
