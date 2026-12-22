using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests.Cryptography
{
    public class CryptographyTests
    {
        [Fact]
        public void BouncyCastleXChacha_EncryptThenDecrypt_ShouldReturnOriginalPlaintext()
        {
            // Arrange
            var originalPlaintext = Encoding.UTF8.GetBytes("love it!");

            // Act
            var key = CreateXChaChaKey();
            var chacha = CreateBouncyCastleXChaCha20Poly1305();
            var ciphertext = chacha.Encrypt(key, originalPlaintext);
            var decryptedPlaintext = chacha.Decrypt(key, ciphertext);

            // Assert
            Assert.Equal(originalPlaintext, decryptedPlaintext);
        }

        [Fact]
        public void MicrosoftXChaCha_EncryptThenDecrypt_ShouldReturnOriginalPlaintext()
        {
            // Arrange
            var originalPlaintext = Encoding.UTF8.GetBytes("This is a secret message for XChaCha20-Poly1305!");

            // Act
            var key = CreateXChaChaKey();
            var chacha = CreateMicrosoftXChaCha20Poly1305();
            var ciphertext = chacha.Encrypt(key, originalPlaintext);
            var decryptedPlaintext = chacha.Decrypt(key, ciphertext);

            // Assert
            Assert.Equal(originalPlaintext, decryptedPlaintext);
        }

        [Fact]
        public void Decrypt_With_Tampered_Ciphertext_Should_Throw_InvalidCipherTextException()
        {
            // Arrange
            var originalPlaintext = Encoding.UTF8.GetBytes("Another secret message.");
            var key = CreateXChaChaKey();
            var chacha = CreateBouncyCastleXChaCha20Poly1305();
            var ciphertext = chacha.Encrypt(key, originalPlaintext);

            // Act: Tamper with the encrypted data itself. It's located after the nonce.
            var ciphertextStartIndex = XChaCha20Constants.NonceSizeInBytes;
            if (ciphertext.Length > ciphertextStartIndex)
            {
                ciphertext[ciphertextStartIndex]++; // Modify the first byte of the encrypted data + tag payload
            }

            // Assert: Decryption must fail if the ciphertext is not authentic.
            // Bouncy Castle throws an InvalidCipherTextException for tag verification failures.
            Assert.Throws<InvalidCipherTextException>(() => chacha.Decrypt(key, ciphertext));
        }

        [Fact]
        public void Decrypt_With_Tampered_Nonce_In_Payload_Should_Throw_InvalidCipherTextException()
        {
            // Arrange
            var key = CreateXChaChaKey();
            var chacha = CreateBouncyCastleXChaCha20Poly1305();
            var originalPlaintext = Encoding.UTF8.GetBytes("A message with a tampered nonce.");
            var ciphertext = chacha.Encrypt(key, originalPlaintext);

            // Act: Tamper with the nonce in the combined payload.
            ciphertext[0]++; // Modify the first byte of the nonce

            // Assert
            // Because the nonce is used to derive the subkey, tampering with it
            // will result in the wrong key being used for decryption, causing a tag mismatch.
            Assert.Throws<InvalidCipherTextException>(() => chacha.Decrypt(key, ciphertext));
        }

        [Fact]
        public void Decrypt_With_Wrong_Key_Should_Throw_InvalidCipherTextException()
        {
            // Arrange
            var key = CreateXChaChaKey();
            var chacha = CreateBouncyCastleXChaCha20Poly1305();
            var originalPlaintext = Encoding.UTF8.GetBytes("A message for a specific key.");
            var ciphertext = chacha.Encrypt(key, originalPlaintext);

            // Create a completely different key for decryption.
            var wrongKey = CreateXChaChaKey();

            // Act & Assert: Attempting to decrypt with the wrong key must fail.
            Assert.Throws<InvalidCipherTextException>(() => chacha.Decrypt(wrongKey, ciphertext));
        }

        [Fact]
        public void Encrypt_WithEmptyPlaintext_ShouldSucceed()
        {
            // Arrange
            var key = CreateXChaChaKey();
            var chacha = CreateBouncyCastleXChaCha20Poly1305();
            var emptyPlaintext = Array.Empty<byte>();

            // Act
            var ciphertext = chacha.Encrypt(key, emptyPlaintext);
            var decryptedPlaintext = chacha.Decrypt(key, ciphertext);

            // Assert
            Assert.Equal(emptyPlaintext, decryptedPlaintext);
            // The output should be exactly the size of the nonce + tag
            Assert.Equal(XChaCha20Constants.NonceSizeInBytes + XChaCha20Constants.TagSizeInBytes, ciphertext.Length);
        }

        [Fact]
        public void MicrosoftChaCha20Poly1305_EncryptDecrypt_ShouldReturnOriginalData()
        {
            var random = new DefaultRandom();

            // Generate a random 32-byte (256-bit) key for ChaCha20
            var key = CreateChaChaKey();

            using var secret = new Secret(key);

            IChaCha20Poly1305 cryptor = new MicrosoftChaCha20Poly1305(random);
            var bytes = new byte[] { 1, 2, 3 };

            var encrypted = cryptor.Encrypt(secret, bytes);
            Assert.True(encrypted.Length == bytes.Length + ChaCha20Constants.TagSizeInBytes + ChaCha20Constants.NonceSizeInBytes);

            var decrypted = cryptor.Decrypt(secret, encrypted);
            Assert.True(decrypted.SequenceEqual(bytes));
        }

        [Fact]
        public void BouncyCastleChaCha20Poly1305_EncryptDecrypt_ShouldReturnOriginalPlaintext()
        {
            var key = CreateChaChaKey();

            using var secret = new Secret(key);

            var bc = CreateBouncyCastleChaCha20Poly1305();
            var bytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };

            var encrypted = bc.Encrypt(secret, bytes);
            var decrypted = bc.Decrypt(secret, encrypted);

            Assert.True(decrypted.SequenceEqual(bytes));
        }

        [Fact]
        public void ChaCha20Poly1305_Compare_ShouldWork()
        {
            var random = new DefaultRandom();

            var key = new byte[ChaCha20Constants.KeySizeInBytes];
            random.Fill(key);

            using var secret = new Secret(key);

            IChaCha20Poly1305 bc = new BouncyCastleChaCha20Poly1305(random);
            IChaCha20Poly1305 ms = new MicrosoftChaCha20Poly1305(random);

            var bytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };

            var encrypted = bc.Encrypt(secret, bytes);
            var decrypted = ms.Decrypt(secret, encrypted);
            Assert.True(decrypted.SequenceEqual(bytes));

            encrypted = ms.Encrypt(secret, bytes);
            decrypted = bc.Decrypt(secret, encrypted);

            Assert.True(decrypted.SequenceEqual(bytes));
        }

        [Fact]
        public void XChaCha20Poly1305_Compare_ShouldWork()
        {
            var key = CreateXChaChaKey();

            using var secret = new Secret(key);

            var bc = CreateBouncyCastleXChaCha20Poly1305();
            var ms = CreateMicrosoftXChaCha20Poly1305();

            var bytes = new byte[] { 1, 2, 3 };

            var encrypted = bc.Encrypt(secret, bytes);
            var decrypted = ms.Decrypt(secret, encrypted);
            Assert.True(decrypted.SequenceEqual(bytes));

            encrypted = ms.Encrypt(secret, bytes);
            decrypted = bc.Decrypt(secret, encrypted);

            Assert.True(decrypted.SequenceEqual(bytes));
        }

        public static TheoryData<string> ChaChaImplementations() =>
            new() { "MicrosoftChaCha20Poly1305", "BouncyCastleChaCha20Poly1305", "MicrosoftXChaCha20Poly1305", "BouncyCastleXChaCha20Poly1305" };

        // a payload is nonce + tag + ciphertext: anything shorter than nonce + tag cannot be one, and the caller must
        // hear that as an argument error, not as whatever the slicing arithmetic happens to throw
        [Theory]
        [MemberData(nameof(ChaChaImplementations))]
        public void Decrypt_Should_Throw_ArgumentException_ForInputShorterThanNonceAndTag(string implementation)
        {
            var (decrypt, key, minimum) = CreateChaCha(implementation);

            for (var length = 0; length < minimum; length++)
            {
                var input = new byte[length];

                var exception = Assert.Throws<ArgumentException>(() => decrypt(key, input));

                Assert.Equal("toDecrypt", exception.ParamName);
            }
        }

        // the boundary: nonce + tag with no ciphertext is long enough to be a payload, so it must reach the tag check
        [Theory]
        [MemberData(nameof(ChaChaImplementations))]
        public void Decrypt_Should_ReachTheTagCheck_ForInputOfExactlyNonceAndTag(string implementation)
        {
            var (decrypt, key, minimum) = CreateChaCha(implementation);

            var exception = Record.Exception(() => decrypt(key, new byte[minimum]));

            Assert.True(exception is CryptographicException or InvalidCipherTextException,
                $"expected a tag mismatch, got {exception?.GetType().Name ?? "no exception"}");
        }

        // the shortest genuine payload: an empty plaintext gives exactly nonce + tag, and it must decrypt
        [Theory]
        [InlineData(false, 28)]
        [InlineData(true, 40)]
        public void EmptyPlaintext_Should_GiveAPayloadOfNonceAndTag_ThatBothImplementationsDecrypt(bool extendedNonce, int expectedLength)
        {
            var random = new DefaultRandom();
            var key = extendedNonce ? CreateXChaChaKey() : CreateChaChaKey();

            (Func<ISecret, byte[], byte[]> Encrypt, Func<ISecret, byte[], byte[]> Decrypt)[] implementations = extendedNonce
                ? [(new MicrosoftXChaCha20Poly1305(random).Encrypt, new MicrosoftXChaCha20Poly1305(random).Decrypt),
                   (new BouncyCastleXChaCha20Poly1305(random).Encrypt, new BouncyCastleXChaCha20Poly1305(random).Decrypt)]
                : [(new MicrosoftChaCha20Poly1305(random).Encrypt, new MicrosoftChaCha20Poly1305(random).Decrypt),
                   (new BouncyCastleChaCha20Poly1305(random).Encrypt, new BouncyCastleChaCha20Poly1305(random).Decrypt)];

            foreach (var from in implementations)
            {
                var payload = from.Encrypt(key, []);

                Assert.Equal(expectedLength, payload.Length);

                foreach (var to in implementations)
                {
                    Assert.Empty(to.Decrypt(key, payload));
                }
            }
        }

        private (Func<ISecret, byte[], byte[]> Decrypt, ISecret Key, int MinimumLength) CreateChaCha(string implementation)
        {
            var random = new DefaultRandom();
            const int chaCha = 12 + 16; // RFC 8439: 96-bit nonce, 128-bit tag. Literals, so a wrong constant in the library cannot move the test with it
            const int xChaCha = 24 + 16; // draft-irtf-cfrg-xchacha: 192-bit nonce

            return implementation switch
            {
                "MicrosoftChaCha20Poly1305" => (new MicrosoftChaCha20Poly1305(random).Decrypt, CreateChaChaKey(), chaCha),
                "BouncyCastleChaCha20Poly1305" => (new BouncyCastleChaCha20Poly1305(random).Decrypt, CreateChaChaKey(), chaCha),
                "MicrosoftXChaCha20Poly1305" => (new MicrosoftXChaCha20Poly1305(random).Decrypt, CreateXChaChaKey(), xChaCha),
                "BouncyCastleXChaCha20Poly1305" => (new BouncyCastleXChaCha20Poly1305(random).Decrypt, CreateXChaChaKey(), xChaCha),
                _ => throw new ArgumentOutOfRangeException(nameof(implementation))
            };
        }

        private BouncyCastleXChaCha20Poly1305 CreateBouncyCastleXChaCha20Poly1305()
        {
            return CreateBouncyCastleXChaCha20Poly1305(new DefaultRandom());
        }

        private BouncyCastleChaCha20Poly1305 CreateBouncyCastleChaCha20Poly1305()
        {
            return CreateBouncyCastleChaCha20Poly1305(new DefaultRandom());
        }

        private BouncyCastleChaCha20Poly1305 CreateBouncyCastleChaCha20Poly1305(IRandom random)
        {
            return new BouncyCastleChaCha20Poly1305(random);
        }

        private BouncyCastleXChaCha20Poly1305 CreateBouncyCastleXChaCha20Poly1305(IRandom random)
        {
            return new BouncyCastleXChaCha20Poly1305(random);
        }

        private MicrosoftXChaCha20Poly1305 CreateMicrosoftXChaCha20Poly1305()
        {
            return CreateMicrosoftXChaCha20Poly1305(new DefaultRandom());
        }

        private MicrosoftXChaCha20Poly1305 CreateMicrosoftXChaCha20Poly1305(IRandom random)
        {
            return new MicrosoftXChaCha20Poly1305(random);
        }

        private ISecret CreateXChaChaKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(XChaCha20Constants.KeySizeInBytes));
        }

        private ISecret CreateChaChaKey()
        {
            return new Secret(RandomNumberGenerator.GetBytes(ChaCha20Constants.KeySizeInBytes));
        }
    }
}