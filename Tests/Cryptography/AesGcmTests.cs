using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Cryptography
{
    public sealed class AesGcmTests
    {
        [Fact]
        public void EncryptThenDecrypt_Should_Roundtrip()
        {
            var aead = new MicrosoftAesGcm(new DefaultRandom());
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("aes-256-gcm payload");

            var encrypted = aead.Encrypt(key, plaintext);
            var decrypted = aead.Decrypt(key, encrypted);

            Assert.Equal(plaintext, decrypted);
            Assert.Equal(
                AesGcmConstants.NonceSizeInBytes + AesGcmConstants.TagSizeInBytes + plaintext.Length,
                encrypted.Length);
        }

        [Fact]
        public void Decrypt_Should_Throw_ForTamperedCiphertext()
        {
            var aead = new MicrosoftAesGcm(new DefaultRandom());
            using var key = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));
            encrypted[^1] ^= 0xFF;

            Assert.ThrowsAny<CryptographicException>(() => aead.Decrypt(key, encrypted));
        }

        [Fact]
        public void Decrypt_Should_Throw_ForWrongKey()
        {
            var aead = new MicrosoftAesGcm(new DefaultRandom());
            using var key = CreateKey();
            using var wrongKey = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));

            Assert.ThrowsAny<CryptographicException>(() => aead.Decrypt(wrongKey, encrypted));
        }

        [Fact]
        public void Encrypt_Should_UseFreshNoncePerMessage()
        {
            var aead = new MicrosoftAesGcm(new DefaultRandom());
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("same message");

            var first = aead.Encrypt(key, plaintext);
            var second = aead.Encrypt(key, plaintext);

            Assert.NotEqual(first, second);
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(AesGcmConstants.KeySizeInBytes));
        }
    }
}
