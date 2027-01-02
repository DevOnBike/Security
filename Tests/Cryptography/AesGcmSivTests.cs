using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Utilities.Encoders;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// AES-256-GCM-SIV (RFC 8452) — known-answer vectors from Appendix C.2 plus
    /// the nonce-misuse-resistance property that motivates the mode.
    /// </summary>
    public sealed class AesGcmSivTests
    {
        private const string KatKeyHex = "0100000000000000000000000000000000000000000000000000000000000000";
        private const string KatNonceHex = "030000000000000000000000";

        /// <summary>
        /// RFC 8452 Appendix C.2: (plaintext, ciphertext, tag) for the key and nonce above.
        /// </summary>
        [Theory]
        [InlineData("0100000000000000", "c2ef328e5c71c83b", "843122130f7364b761e0b97427e3df28")]
        [InlineData("010000000000000000000000", "9aab2aeb3faa0a34aea8e2b1", "8ca50da9ae6559e48fd10f6e5c9ca17e")]
        public void EncryptAndDecrypt_Should_MatchRfc8452KnownAnswerVectors(
            string plaintextHex, string ciphertextHex, string tagHex)
        {
            using var key = new Secret(Hex.Decode(KatKeyHex));
            var nonce = Hex.Decode(KatNonceHex);
            var plaintext = Hex.Decode(plaintextHex);
            var aead = new BouncyCastleAesGcmSiv(new DefaultRandom());

            // our wire format: nonce + tag + ciphertext
            var expected = KatNonceHex + tagHex + ciphertextHex;

            var encrypted = aead.Encrypt(key, nonce, plaintext);

            Assert.Equal(expected, Hex.ToHexString(encrypted));
            Assert.Equal(plaintext, aead.Decrypt(key, encrypted));
        }

        [Fact]
        public void Encrypt_Should_BeDeterministic_ForSameKeyNonceAndPlaintext()
        {
            // the SIV property: nonce reuse degrades to determinism instead of
            // catastrophic failure, so equal inputs must give equal outputs
            using var key = CreateKey();
            var nonce = RandomNumberGenerator.GetBytes(BouncyCastleAesGcmSiv.NonceSizeInBytes);
            var plaintext = Encoding.UTF8.GetBytes("same message");
            var aead = new BouncyCastleAesGcmSiv(new DefaultRandom());

            Assert.Equal(aead.Encrypt(key, nonce, plaintext), aead.Encrypt(key, nonce, plaintext));
        }

        [Fact]
        public void EncryptThenDecrypt_Should_Roundtrip()
        {
            using var key = CreateKey();
            var aead = new BouncyCastleAesGcmSiv(new DefaultRandom());
            var plaintext = Encoding.UTF8.GetBytes("aes-256-gcm-siv payload");

            var encrypted = aead.Encrypt(key, plaintext);

            Assert.Equal(plaintext, aead.Decrypt(key, encrypted));
        }

        [Fact]
        public void Decrypt_Should_Throw_ForTamperedCiphertext()
        {
            using var key = CreateKey();
            var aead = new BouncyCastleAesGcmSiv(new DefaultRandom());

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));
            encrypted[^1] ^= 0xFF;

            Assert.Throws<InvalidCiphertextException>(() => aead.Decrypt(key, encrypted));
        }

        [Fact]
        public void Encrypt_Should_UseFreshNoncePerMessage()
        {
            using var key = CreateKey();
            var aead = new BouncyCastleAesGcmSiv(new DefaultRandom());
            var plaintext = Encoding.UTF8.GetBytes("same message");

            Assert.NotEqual(aead.Encrypt(key, plaintext), aead.Encrypt(key, plaintext));
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(BouncyCastleAesGcmSiv.KeySizeInBytes));
        }
    }
}
