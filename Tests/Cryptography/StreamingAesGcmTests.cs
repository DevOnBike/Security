using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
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

            AssertRefused(implementation, () => aead.Decrypt(key, new MemoryStream(tampered), new MemoryStream()));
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

            AssertRefused(implementation, () => aead.Decrypt(key, new MemoryStream(truncated), new MemoryStream()));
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

            AssertRefused(implementation, () => aead.Decrypt(wrongKey, encrypted, new MemoryStream()));
        }

        // a last chunk that is shorter than its tag has nothing to check: both classes find that themselves
        [Theory]
        [MemberData(nameof(Implementations))]
        public void Decrypt_Should_Throw_ForAStreamThatEndsInsideATag(string implementation)
        {
            var aead = Resolve(implementation);
            using var key = CreateKey();

            using var encrypted = new MemoryStream();
            aead.Encrypt(key, new MemoryStream(Encoding.UTF8.GetBytes("payload")), encrypted);

            var headerSize = AbstractStreamingAesGcm.SaltSizeInBytes + AbstractStreamingAesGcm.NoncePrefixSizeInBytes;
            var truncated = encrypted.ToArray().AsSpan(0, headerSize + AbstractStreamingAesGcm.TagSizeInBytes - 1).ToArray();

            Assert.Throws<InvalidCiphertextException>(() => aead.Decrypt(key, new MemoryStream(truncated), new MemoryStream()));
        }

        // the type is a part of the contract: a caller catches it
        private static void AssertRefused(string implementation, Action decrypt)
        {
            var error = Record.Exception(decrypt);

            Assert.IsType(implementation == "bouncycastle" ? typeof(InvalidCiphertextException) : typeof(AuthenticationTagMismatchException), error);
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

        // The key is input to HKDF, and HKDF adds no strength: a stream under an empty key can be read by everybody
        // (the salt is in the header), and a stream under a 5-byte key by whoever tries 2^40 keys.
        [Theory]
        [InlineData("microsoft", 0)]
        [InlineData("microsoft", 1)]
        [InlineData("microsoft", 16)]
        [InlineData("microsoft", 31)]
        [InlineData("bouncycastle", 0)]
        [InlineData("bouncycastle", 1)]
        [InlineData("bouncycastle", 16)]
        [InlineData("bouncycastle", 31)]
        public void EncryptDecrypt_Should_RefuseAKeyBelow256Bits_BeforeTheyTouchAStream(string implementation, int keyLength)
        {
            var aead = Resolve(implementation);
            using var shortKey = new Secret(new byte[keyLength]);
            using var input = new MemoryStream(new byte[100]);
            using var output = new MemoryStream();

            var onEncrypt = Assert.Throws<ArgumentException>(() => aead.Encrypt(shortKey, input, output));

            Assert.Equal("key", onEncrypt.ParamName);
            Assert.Equal(0, input.Position);
            Assert.Equal(0, output.Length);   // not even the header

            using var key = CreateKey();
            using var encrypted = new MemoryStream();

            aead.Encrypt(key, new MemoryStream(new byte[100]), encrypted);
            encrypted.Position = 0;

            var onDecrypt = Assert.Throws<ArgumentException>(() => aead.Decrypt(shortKey, encrypted, output));

            Assert.Equal("key", onDecrypt.ParamName);
            Assert.Equal(0, encrypted.Position);
            Assert.Equal(0, output.Length);
        }

        [Theory]
        [InlineData("microsoft", 32)]
        [InlineData("microsoft", 64)]
        [InlineData("bouncycastle", 32)]
        [InlineData("bouncycastle", 64)]
        public void EncryptDecrypt_Should_AcceptAKeyOf256BitsOrMore(string implementation, int keyLength)
        {
            var aead = Resolve(implementation);
            using var key = new Secret(RandomNumberGenerator.GetBytes(keyLength));
            var plaintext = RandomNumberGenerator.GetBytes(1000);

            using var encrypted = new MemoryStream();

            aead.Encrypt(key, new MemoryStream(plaintext), encrypted);
            encrypted.Position = 0;

            using var decrypted = new MemoryStream();

            aead.Decrypt(key, encrypted, decrypted);

            Assert.Equal(plaintext, decrypted.ToArray());
            Assert.Equal(32, AbstractStreamingAesGcm.MinKeySizeInBytes);
            Assert.Throws<ArgumentNullException>(() => aead.Encrypt(null!, new MemoryStream(), new MemoryStream()));
            Assert.Throws<ArgumentNullException>(() => aead.Decrypt(null!, new MemoryStream(), new MemoryStream()));
        }

        private static Secret CreateKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes));
        }
    }
}
