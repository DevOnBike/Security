using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Tests both <see cref="IAesGcm"/> implementations and enforces that they stay
    /// byte-compatible (nonce + tag + ciphertext), like the ChaCha20 pairs.
    /// </summary>
    public sealed class AesGcmTests
    {
        public static TheoryData<string> Implementations()
        {
            return new TheoryData<string> { "microsoft", "bouncycastle" };
        }

        private static IAesGcm Resolve(string name)
        {
            return name == "microsoft"
                ? new MicrosoftAesGcm(new DefaultRandom())
                : new BouncyCastleAesGcm(new DefaultRandom());
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void EncryptThenDecrypt_Should_Roundtrip(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("aes-256-gcm payload");

            var encrypted = aead.Encrypt(key, plaintext);
            var decrypted = aead.Decrypt(key, encrypted);

            Assert.Equal(plaintext, decrypted);
            Assert.Equal(
                AesGcmConstants.NonceSizeInBytes + AesGcmConstants.TagSizeInBytes + plaintext.Length,
                encrypted.Length);
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForTamperedCiphertext(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));
            encrypted[^1] ^= 0xFF;

            AssertRefused(implementation, () => aead.Decrypt(key, encrypted));
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForWrongKey(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            using var wrongKey = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));

            AssertRefused(implementation, () => aead.Decrypt(wrongKey, encrypted));
        }

        // the type is a part of the contract: a caller catches it
        private static void AssertRefused(string implementation, Action decrypt)
        {
            var error = Record.Exception(decrypt);

            Assert.IsType(implementation == "bouncycastle" ? typeof(InvalidCiphertextException) : typeof(AuthenticationTagMismatchException), error);
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Encrypt_Should_UseFreshNoncePerMessage(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("same message");

            var first = aead.Encrypt(key, plaintext);
            var second = aead.Encrypt(key, plaintext);

            Assert.NotEqual(first, second);
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var microsoft = new MicrosoftAesGcm(new DefaultRandom());
            var bouncyCastle = new BouncyCastleAesGcm(new DefaultRandom());
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("cross-implementation payload");

            // each implementation must open what the other sealed (shared wire format)
            Assert.Equal(plaintext, bouncyCastle.Decrypt(key, microsoft.Encrypt(key, plaintext)));
            Assert.Equal(plaintext, microsoft.Decrypt(key, bouncyCastle.Encrypt(key, plaintext)));
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(AesGcmConstants.KeySizeInBytes));
        }
    }
}
