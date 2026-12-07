#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Tests for the HPKE (RFC 9180) wrapper (.NET 11, experimental SYSLIB5009),
    /// including the post-quantum hybrid suite ML-KEM-768 + P-256.
    /// Skipped silently where the platform does not support the suite.
    /// </summary>
    public sealed class HpkeTests
    {
        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("sealed with HPKE");
        private static readonly byte[] Aad = Encoding.UTF8.GetBytes("header");

        public static TheoryData<string> Suites()
        {
            return new TheoryData<string> { "pq-hybrid", "classical" };
        }

        [Experimental("SYSLIB5009")]
        private static HpkeSuite Resolve(string name)
        {
            return name == "pq-hybrid"
                ? MicrosoftHpke.RecommendedSuite
                : new HpkeSuite(HpkeKem.DHKEM_P256_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM);
        }

        [Theory]
        [MemberData(nameof(Suites))]
        [Experimental("SYSLIB5009")]
        public void SealOpen_Should_Roundtrip(string suiteName)
        {
            var suite = Resolve(suiteName);

            if (!Hpke.IsSupported(suite))
            {
                return; // platform without HPKE / suite support
            }

            var hpke = new MicrosoftHpke(suite);
            var (encapsulationKey, decapsulationKey) = hpke.GenerateKeyPair();

            var (encapsulatedSecret, ciphertext) = hpke.Seal(encapsulationKey, Plaintext, Aad);
            var opened = hpke.Open(decapsulationKey, encapsulatedSecret, ciphertext, Aad);

            Assert.Equal(Plaintext, opened);
        }

        [Fact]
        [Experimental("SYSLIB5009")]
        public void Open_Should_Fail_ForWrongAssociatedData()
        {
            var suite = MicrosoftHpke.RecommendedSuite;

            if (!Hpke.IsSupported(suite))
            {
                return;
            }

            var hpke = new MicrosoftHpke(suite);
            var (encapsulationKey, decapsulationKey) = hpke.GenerateKeyPair();

            var (encapsulatedSecret, ciphertext) = hpke.Seal(encapsulationKey, Plaintext, Aad);

            Assert.ThrowsAny<CryptographicException>(() =>
                hpke.Open(decapsulationKey, encapsulatedSecret, ciphertext, Encoding.UTF8.GetBytes("other")));
        }

        [Fact]
        [Experimental("SYSLIB5009")]
        public void Seal_Should_ProduceFreshEncapsulatedSecretPerMessage()
        {
            var suite = MicrosoftHpke.RecommendedSuite;

            if (!Hpke.IsSupported(suite))
            {
                return;
            }

            var hpke = new MicrosoftHpke(suite);
            var (encapsulationKey, _) = hpke.GenerateKeyPair();

            var (first, _) = hpke.Seal(encapsulationKey, Plaintext);
            var (second, _) = hpke.Seal(encapsulationKey, Plaintext);

            Assert.NotEqual(first, second);
        }
    }
}
#endif
