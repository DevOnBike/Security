using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Cryptography
{
    /// <summary>
    /// Tests both <see cref="IStreamingAead"/> implementations: roundtrips across
    /// chunk boundaries, tamper/truncation detection, and byte-compatibility
    /// between the Microsoft and Bouncy Castle variants.
    /// </summary>
    public sealed class StreamingAesGcmTests
    {
        public static TheoryData<string> Implementations()
        {
            return new TheoryData<string> { "microsoft", "bouncycastle" };
        }

        private static IStreamingAead Resolve(string name)
        {
            return name == "microsoft"
                ? new MicrosoftStreamingAesGcm()
                : new BouncyCastleStreamingAesGcm();
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void EncryptDecrypt_Should_Roundtrip_AcrossChunkBoundaries(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();

            // empty, sub-chunk, exactly one chunk, and multi-chunk payloads
            foreach (var size in new[] { 0, 10, AbstractStreamingAesGcm.ChunkSizeInBytes, 150_000 })
            {
                var plaintext = RandomNumberGenerator.GetBytes(size);

                using var encrypted = new MemoryStream();
                aead.Encrypt(key, new MemoryStream(plaintext), encrypted);

                using var decrypted = new MemoryStream();
                encrypted.Position = 0;
                aead.Decrypt(key, encrypted, decrypted);

                Assert.Equal(plaintext, decrypted.ToArray());
            }
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForTamperedByte(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            var plaintext = RandomNumberGenerator.GetBytes(150_000); // 3 chunks

            using var encrypted = new MemoryStream();
            aead.Encrypt(key, new MemoryStream(plaintext), encrypted);

            var tampered = encrypted.ToArray();
            tampered[tampered.Length / 2] ^= 0xFF; // middle chunk

            Assert.ThrowsAny<CryptographicException>(() =>
                aead.Decrypt(key, new MemoryStream(tampered), new MemoryStream()));
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForTruncatedStream(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            var plaintext = RandomNumberGenerator.GetBytes(150_000);

            using var encrypted = new MemoryStream();
            aead.Encrypt(key, new MemoryStream(plaintext), encrypted);

            // cut the final chunk off entirely: a naive scheme would silently return a prefix
            var full = encrypted.ToArray();
            var headerSize = AbstractStreamingAesGcm.SaltSizeInBytes + AbstractStreamingAesGcm.NoncePrefixSizeInBytes;
            var chunkSize = AbstractStreamingAesGcm.ChunkSizeInBytes + AbstractStreamingAesGcm.TagSizeInBytes;
            var truncated = full.AsSpan(0, headerSize + 2 * chunkSize).ToArray();

            Assert.ThrowsAny<CryptographicException>(() =>
                aead.Decrypt(key, new MemoryStream(truncated), new MemoryStream()));
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForWrongKey(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();
            using var wrongKey = CreateKey();

            using var encrypted = new MemoryStream();
            aead.Encrypt(key, new MemoryStream(Encoding.UTF8.GetBytes("payload")), encrypted);
            encrypted.Position = 0;

            Assert.ThrowsAny<CryptographicException>(() =>
                aead.Decrypt(wrongKey, encrypted, new MemoryStream()));
        }

        [Fact]
        public void Implementations_Compare_ShouldWork()
        {
            var microsoft = new MicrosoftStreamingAesGcm();
            var bouncyCastle = new BouncyCastleStreamingAesGcm();
            using var key = CreateKey();
            var plaintext = RandomNumberGenerator.GetBytes(100_000); // crosses a chunk boundary

            // each implementation must open what the other sealed (shared wire format)
            using var sealedByMs = new MemoryStream();
            microsoft.Encrypt(key, new MemoryStream(plaintext), sealedByMs);
            sealedByMs.Position = 0;

            using var openedByBc = new MemoryStream();
            bouncyCastle.Decrypt(key, sealedByMs, openedByBc);
            Assert.Equal(plaintext, openedByBc.ToArray());

            using var sealedByBc = new MemoryStream();
            bouncyCastle.Encrypt(key, new MemoryStream(plaintext), sealedByBc);
            sealedByBc.Position = 0;

            using var openedByMs = new MemoryStream();
            microsoft.Decrypt(key, sealedByBc, openedByMs);
            Assert.Equal(plaintext, openedByMs.ToArray());
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes));
        }
    }
}
