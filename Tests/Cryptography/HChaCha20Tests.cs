using DevOnBike.Heimdall.Cryptography;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Known-answer tests for the HChaCha20 subkey derivation.
    /// These pin the implementation to the IETF specification
    /// (draft-irtf-cfrg-xchacha, section 2.2.1). A non-conformant HChaCha20
    /// silently produces XChaCha20-Poly1305 ciphertexts that are incompatible
    /// with libsodium and every other standard implementation.
    /// </summary>
    public sealed class HChaCha20Tests
    {
        [Fact]
        public void DeriveSubKey_Should_MatchIetfTestVector()
        {
            // Arrange: test vector from draft-irtf-cfrg-xchacha-03, section 2.2.1.
            var key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            var nonce = Convert.FromHexString("000000090000004a0000000031415927");
            var expectedSubKey = Convert.FromHexString("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");

            // Act
            var subKey = HChaCha20.DeriveSubKey(key, nonce);

            // Assert
            Assert.Equal(expectedSubKey, subKey);
        }

        [Fact]
        public void DeriveSubKey_Should_RejectInvalidKeyLength()
        {
            var nonce = new byte[16];

            Assert.Throws<ArgumentException>(() => HChaCha20.DeriveSubKey(new byte[16], nonce));
        }

        [Fact]
        public void DeriveSubKey_Should_RejectTooShortNonce()
        {
            var key = new byte[32];

            Assert.Throws<ArgumentException>(() => HChaCha20.DeriveSubKey(key, new byte[12]));
        }
    }
}
