using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests for SLH-DSA (FIPS 205). The fast "f" parameter set keeps the suite quick;
    /// the library default is the small "s" set.
    /// </summary>
    public sealed class SlhDsaTests
    {
        private static readonly SlhDsaParameters TestParameters = SlhDsaParameters.slh_dsa_sha2_128f;

        [Fact]
        public void GenerateKeyPair_Should_ReturnKeys()
        {
            var generator = CreateGenerator();

            var keyPair = generator.GenerateKeyPair();

            Assert.NotNull(keyPair);
            Assert.NotEmpty(keyPair.Public.Content);
            Assert.NotEmpty(keyPair.Private.Content);
        }

        [Fact]
        public void SignThenVerify_Should_Succeed()
        {
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = CreateSigner();
            var data = Encoding.UTF8.GetBytes("message signed with SLH-DSA");

            var signature = signer.CreateSignature(data, keyPair);

            Assert.True(signer.VerifySignature(data, signature, keyPair));
        }

        [Fact]
        public void Verify_Should_Fail_ForTamperedData()
        {
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = CreateSigner();
            var data = Encoding.UTF8.GetBytes("original");

            var signature = signer.CreateSignature(data, keyPair);

            Assert.False(signer.VerifySignature(Encoding.UTF8.GetBytes("tampered"), signature, keyPair));
        }

        [Fact]
        [System.Diagnostics.CodeAnalysis.Experimental("SYSLIB5006")]
        public void MicrosoftSigner_SignThenVerify_Should_Succeed_WhenPlatformSupportsIt()
        {
            if (!System.Security.Cryptography.SlhDsa.IsSupported)
            {
                return; // platform without SLH-DSA support: nothing to test
            }

            using var key = System.Security.Cryptography.SlhDsa.GenerateKey(
                System.Security.Cryptography.SlhDsaAlgorithm.SlhDsaSha2_128f);

            var signer = new MicrosoftSlhDsaSigner();
            var data = Encoding.UTF8.GetBytes("message for the platform-native SLH-DSA");

            var signature = signer.CreateSignature(data, key.ExportPkcs8PrivateKey());

            Assert.True(signer.VerifySignature(data, signature, key.ExportSubjectPublicKeyInfo()));
            Assert.False(signer.VerifySignature(Encoding.UTF8.GetBytes("other"), signature, key.ExportSubjectPublicKeyInfo()));
        }

        private static SlhDsaKeysGenerator CreateGenerator()
        {
            return new SlhDsaKeysGenerator(RecommendedSecureRandom.Instance, TestParameters);
        }

        private static SlhDsaSigner CreateSigner()
        {
            return new SlhDsaSigner(RecommendedSecureRandom.Instance, TestParameters);
        }
    }
}
