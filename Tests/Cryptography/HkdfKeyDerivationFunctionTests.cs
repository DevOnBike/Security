using DevOnBike.Heimdall.Cryptography;

namespace DevOnBike.Security.Tests.Cryptography
{
    public sealed class HkdfKeyDerivationFunctionTests
    {
        [Fact]
        public void DeriveKey_Should_MatchRfc5869TestCase1()
        {
            // RFC 5869, Appendix A, Test Case 1 (HKDF-SHA256).
            var ikm = Convert.FromHexString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
            var salt = Convert.FromHexString("000102030405060708090a0b0c");
            var info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
            var expected = Convert.FromHexString(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

            var kdf = new HkdfKeyDerivationFunction();

            // Mapping documented on the class: label -> HKDF salt, context -> HKDF info.
            var okm = kdf.DeriveKey(ikm, 42, salt, info);

            Assert.Equal(expected, okm);
        }

        [Fact]
        public void DeriveKey_Should_RejectNonPositiveLength()
        {
            var kdf = new HkdfKeyDerivationFunction();

            Assert.Throws<ArgumentOutOfRangeException>(() => kdf.DeriveKey(new byte[32], 0, [], []));
        }
    }
}
