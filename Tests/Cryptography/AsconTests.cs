using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Ascon-AEAD128 and Ascon-Hash256 (NIST SP 800-232). The primitive itself is
    /// Bouncy Castle's (validated upstream against the NIST KATs); these tests pin
    /// our framing, failure modes and the digest contract.
    /// </summary>
    public sealed class AsconTests
    {
        [Fact]
        public void Aead_EncryptThenDecrypt_Should_Roundtrip()
        {
            var aead = new BouncyCastleAsconAead128(new DefaultRandom());
            using var key = CreateKey();

            foreach (var size in new[] { 0, 1, 16, 1000 })
            {
                var plaintext = RandomNumberGenerator.GetBytes(size);
                var encrypted = aead.Encrypt(key, plaintext);

                Assert.Equal(
                    AsconConstants.NonceSizeInBytes + AsconConstants.TagSizeInBytes + size,
                    encrypted.Length);
                Assert.Equal(plaintext, aead.Decrypt(key, encrypted));
            }
        }

        [Fact]
        public void Aead_Decrypt_Should_Throw_ForTamperedCiphertext()
        {
            var aead = new BouncyCastleAsconAead128(new DefaultRandom());
            using var key = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));
            encrypted[^1] ^= 0xFF;

            Assert.Throws<InvalidCiphertextException>(() => aead.Decrypt(key, encrypted));
        }

        [Fact]
        public void Aead_Decrypt_Should_Throw_ForWrongKey()
        {
            var aead = new BouncyCastleAsconAead128(new DefaultRandom());
            using var key = CreateKey();
            using var wrongKey = CreateKey();

            var encrypted = aead.Encrypt(key, Encoding.UTF8.GetBytes("payload"));

            Assert.Throws<InvalidCiphertextException>(() => aead.Decrypt(wrongKey, encrypted));
        }

        [Fact]
        public void Aead_Encrypt_Should_UseFreshNoncePerMessage()
        {
            var aead = new BouncyCastleAsconAead128(new DefaultRandom());
            using var key = CreateKey();
            var plaintext = Encoding.UTF8.GetBytes("same message");

            Assert.NotEqual(aead.Encrypt(key, plaintext), aead.Encrypt(key, plaintext));
        }

        [Fact]
        public void Hash_Should_Produce32ByteDeterministicDigest()
        {
            var hasher = BouncyCastleAsconHash256.Instance;
            var data = Encoding.UTF8.GetBytes("ascon hash input");

            var first = hasher.Hash(data);
            var second = hasher.Hash(data);

            Assert.Equal(32, hasher.HashSizeInBytes);
            Assert.Equal(32, first.Length);
            Assert.Equal(first, second);
            Assert.NotEqual(first, hasher.Hash(Encoding.UTF8.GetBytes("different input")));
        }

        [Fact]
        public async Task HashAsync_Should_MatchSynchronousHash()
        {
            var hasher = BouncyCastleAsconHash256.Instance;
            var data = RandomNumberGenerator.GetBytes(10_000); // crosses the internal buffer size

            var expected = hasher.Hash(data);
            var actual = await hasher.HashAsync(new MemoryStream(data), CancellationToken.None);

            Assert.Equal(expected, actual);
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(AsconConstants.KeySizeInBytes));
        }
    }
}
