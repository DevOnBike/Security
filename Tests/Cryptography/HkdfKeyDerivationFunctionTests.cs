using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Tests both HKDF implementations against RFC 5869 and against each other.
    /// </summary>
    public sealed class HkdfKeyDerivationFunctionTests
    {
        public static TheoryData<string> Implementations()
        {
            return new TheoryData<string> { "microsoft", "bouncycastle" };
        }

        private static IKeyDerivationFunction Resolve(string name)
        {
            return name == "microsoft"
                ? new MicrosoftHkdfKeyDerivationFunction()
                : new BouncyCastleHkdfKeyDerivationFunction();
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void DeriveKey_Should_MatchRfc5869TestCase1(string implementation)
        {
            // RFC 5869, Appendix A, Test Case 1 (HKDF-SHA256).
            var ikm = Convert.FromHexString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
            var salt = Convert.FromHexString("000102030405060708090a0b0c");
            var info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
            var expected = Convert.FromHexString(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

            var kdf = Resolve(implementation);

            // Mapping documented on the classes: label -> HKDF salt, context -> HKDF info.
            var okm = kdf.DeriveKey(ikm, 42, salt, info);

            Assert.Equal(expected, okm);
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void DeriveKey_Should_RejectNonPositiveLength(string implementation)
        {
            var kdf = Resolve(implementation);

            Assert.Throws<ArgumentOutOfRangeException>(() => kdf.DeriveKey(new byte[32], 0, [], []));
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var ikm = RandomNumberGenerator.GetBytes(32);
            var label = RandomNumberGenerator.GetBytes(16);
            var context = RandomNumberGenerator.GetBytes(16);

            var microsoft = new MicrosoftHkdfKeyDerivationFunction().DeriveKey(ikm, 64, label, context);
            var bouncyCastle = new BouncyCastleHkdfKeyDerivationFunction().DeriveKey(ikm, 64, label, context);

            Assert.Equal(microsoft, bouncyCastle);
        }
    }
}
