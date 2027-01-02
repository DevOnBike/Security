using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Security.Tests.PdfSigning;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// <c>IHybridDecryptor.Decrypt(ciphertext, ISecret, ISecret)</c>: both private keys come from secrets. The wipe of the
    /// key buffers is in <c>SecretWipeTests</c>.
    /// </summary>
    public sealed class HybridDecryptionWithSecretsTests
    {
        private static readonly byte[] Plaintext = "a message for two sealed keys"u8.ToArray();

        private static readonly Lazy<IAsymmetricKeyPair> EcKeys = new(() => new EcdhKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> X25519Keys = new(() => new X25519KeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> MlKemKeys = new(() => new MlKemKeysGenerator().GenerateKeyPair());

        private static IAsymmetricKeyPair Classical(string scheme) => scheme == "EC" ? EcKeys.Value : X25519Keys.Value;

        private static IHybridCiphertext Message(string scheme) => new HybridEncryptor().Encrypt(Plaintext, Classical(scheme).Public, MlKemKeys.Value.Public);

        private static HybridCiphertext With(IHybridCiphertext source, string field, Func<byte[], byte[]> change)
        {
            byte[] Pick(string name, byte[] current) => name == field ? change(current) : current;

            return new HybridCiphertext
            {
                ClassicalEncapsulation = Pick(nameof(IHybridCiphertext.ClassicalEncapsulation), source.ClassicalEncapsulation),
                PqcEncapsulation = Pick(nameof(IHybridCiphertext.PqcEncapsulation), source.PqcEncapsulation),
                Ciphertext = Pick(nameof(IHybridCiphertext.Ciphertext), source.Ciphertext),
                Nonce = Pick(nameof(IHybridCiphertext.Nonce), source.Nonce)
            };
        }

        [Theory]
        [InlineData("EC", true)]
        [InlineData("EC", false)]
        [InlineData("X25519", true)]
        [InlineData("X25519", false)]
        public void TwoSealedKeys_Should_DecryptTheMessage(string scheme, bool acceptLegacy)
        {
            // Arrange
            var message = Message(scheme);
            var decryptor = new HybridDecryptor(new MlKemEncapsulation(), acceptLegacy);
            using var vault = SecretVault.Create();
            using var classical = vault.Seal(Classical(scheme).Private.Content);
            using var pqc = vault.Seal(MlKemKeys.Value.Private.Content);

            // Act, Assert: on the class and through the interface, two times with the same secrets
            Assert.Equal(Plaintext, decryptor.Decrypt(message, classical, pqc));
            Assert.Equal(Plaintext, ((IHybridDecryptor)decryptor).Decrypt(message, classical, pqc));
        }

        [Fact]
        public void ACiphertextOfAnEarlierVersion_Should_DecryptWithSecrets_UnlessTheSwitchIsOff()
        {
            // Arrange: real output of the code before 11.2.0
            var message = new HybridCiphertext
            {
                ClassicalEncapsulation = Convert.FromBase64String(HybridLegacyVectors.EcClassical),
                PqcEncapsulation = Convert.FromBase64String(HybridLegacyVectors.EcPqc),
                Ciphertext = Convert.FromBase64String(HybridLegacyVectors.EcCiphertext),
                Nonce = Convert.FromBase64String(HybridLegacyVectors.EcNonce)
            };
            using var classical = new Secret(Convert.FromBase64String(HybridLegacyVectors.EcPrivate));
            using var pqc = new Secret(Convert.FromBase64String(HybridLegacyVectors.KemPrivate));

            // Act, Assert
            Assert.Equal(Convert.FromBase64String(HybridLegacyVectors.Plaintext), new HybridDecryptor().Decrypt(message, classical, pqc));
            Assert.ThrowsAny<CryptographicException>(() => new HybridDecryptor(new MlKemEncapsulation(), acceptLegacyKeyDerivation: false).Decrypt(message, classical, pqc));
        }

        [Theory]
        [InlineData("EC")]
        [InlineData("X25519")]
        public void AnotherKey_OrAChangedMessage_Should_BeACryptographicException(string scheme)
        {
            // Arrange
            var message = Message(scheme);
            var decryptor = new HybridDecryptor();
            using var classical = new Secret(Classical(scheme).Private.Content);
            using var pqc = new Secret(MlKemKeys.Value.Private.Content);
            using var otherClassical = new Secret((scheme == "EC" ? new EcdhKeysGenerator().GenerateKeyPair() : new X25519KeysGenerator().GenerateKeyPair()).Private.Content);
            using var otherPqc = new Secret(new MlKemKeysGenerator().GenerateKeyPair().Private.Content);

            // Act, Assert
            Assert.ThrowsAny<CryptographicException>(() => decryptor.Decrypt(message, otherClassical, pqc));
            Assert.ThrowsAny<CryptographicException>(() => decryptor.Decrypt(message, classical, otherPqc));

            foreach (var field in new[] { nameof(IHybridCiphertext.PqcEncapsulation), nameof(IHybridCiphertext.Ciphertext), nameof(IHybridCiphertext.Nonce) })
            {
                var changed = With(message, field, bytes => [.. bytes[..^1], (byte)(bytes[^1] ^ 1)]);

                Assert.ThrowsAny<CryptographicException>(() => decryptor.Decrypt(changed, classical, pqc));
            }
        }

        // The object comes out of a deserializer, and a field that the sender left out is null there.
        [Theory]
        [InlineData(nameof(IHybridCiphertext.ClassicalEncapsulation), true, 1, 0)]
        [InlineData(nameof(IHybridCiphertext.PqcEncapsulation), false, 1, 0)]
        [InlineData(nameof(IHybridCiphertext.Ciphertext), true, 0, 0)]
        [InlineData(nameof(IHybridCiphertext.Nonce), false, 1, 1)]
        public void AMissingField_Should_BeRefusedAsWithKeyObjects_BeforeAnUnneededKeyIsRead(string field, bool cryptographic, int readsOfClassical, int readsOfPqc)
        {
            // Arrange
            var forged = With(Message("EC"), field, _ => null);
            var classical = new RecordingSecret(EcKeys.Value.Private.Content);
            var pqc = new RecordingSecret(MlKemKeys.Value.Private.Content);

            // Act
            var error = Record.Exception(() => new HybridDecryptor().Decrypt(forged, classical, pqc));

            // Assert
            Assert.IsAssignableFrom(cryptographic ? typeof(CryptographicException) : typeof(ArgumentException), error);
            Assert.Equal((readsOfClassical, readsOfPqc), (classical.Reads, pqc.Reads));
        }

        [Fact]
        public void TheClassicalKey_Should_BeWiped_BeforeThePostQuantumKeyIsRead()
        {
            // Arrange
            var classical = new RecordingSecret(EcKeys.Value.Private.Content);
            var pqc = new RecordingSecret(MlKemKeys.Value.Private.Content);
            var seen = (Reads: 0, Wiped: false);
            var decapsulator = new RecordingDecapsulator
            {
                DuringTheCall = () => seen = (classical.Reads, classical.LastBuffer.All(b => b == 0)),
                FailWith = new TimeoutException()
            };

            // Act
            Assert.Throws<TimeoutException>(() => new HybridDecryptor(decapsulator).Decrypt(Message("EC"), classical, pqc));

            // Assert
            Assert.Equal((1, true), seen);
            Assert.Equal(1, pqc.Reads);
            Assert.Equal(MlKemKeys.Value.Private.Content, decapsulator.KeyDuringTheCall);
            Assert.All(decapsulator.KeyArray, b => Assert.Equal(0, b));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ADecryptorWithTheEarlierOverloadOnly_Should_GetBothKeys_InBuffersThatAreWiped(bool fails)
        {
            // Arrange
            var classical = RandomNumberGenerator.GetBytes(40);
            var pqc = RandomNumberGenerator.GetBytes(50);
            var message = Message("EC");
            var decryptor = new RecordingHybridDecryptor { FailWith = fails ? new TimeoutException() : null };

            // Act
            byte[] Decrypt() => ((IHybridDecryptor)decryptor).Decrypt(message, new Secret(classical), new Secret(pqc));

            if (fails)
            {
                Assert.Throws<TimeoutException>(Decrypt);
            }
            else
            {
                Assert.Equal([1, 2, 3], Decrypt());
            }

            // Assert
            Assert.Same(message, decryptor.Ciphertext);
            Assert.Equal([classical, pqc], decryptor.KeysDuringTheCall);
            Assert.All(decryptor.KeyArrays, key => Assert.All(key, b => Assert.Equal(0, b)));
        }

        [Fact]
        public void ASecondKeyThatDoesNotOpen_Should_LeaveTheFirstOneWiped()
        {
            // Arrange
            var classical = new RecordingSecret(EcKeys.Value.Private.Content);
            var decryptor = new RecordingHybridDecryptor();

            // Act, Assert: in the body of the interface, and in the class of the library
            Assert.Throws<TimeoutException>(() => ((IHybridDecryptor)decryptor).Decrypt(Message("EC"), classical, new SecretThatFailsAfterItWrote(50)));
            Assert.Equal(1, classical.Reads);
            Assert.All(classical.LastBuffer, b => Assert.Equal(0, b));
            Assert.Null(decryptor.KeyArrays);

            Assert.Throws<TimeoutException>(() => new HybridDecryptor().Decrypt(Message("EC"), classical, new SecretThatFailsAfterItWrote(50)));
            Assert.Equal(2, classical.Reads);
            Assert.All(classical.LastBuffer, b => Assert.Equal(0, b));
        }

        [Fact]
        public void AClassicalKeyThatDoesNotOpen_Should_KeepItsException_AndThePostQuantumKeyIsNotRead()
        {
            // Arrange
            var vault = SecretVault.Create();
            var damaged = vault.Seal(EcKeys.Value.Private.Content);
            var disposed = vault.Seal(EcKeys.Value.Private.Content);
            var orphan = vault.Seal(EcKeys.Value.Private.Content);
            var message = Message("EC");
            var pqc = new RecordingSecret(MlKemKeys.Value.Private.Content);
            var recording = new RecordingHybridDecryptor();

            damaged.Record[^1] ^= 1;
            disposed.Dispose();

            // Act, Assert: the class of the library, and the body of the interface
            Func<IHybridCiphertext, ISecret, ISecret, byte[]>[] forms = [new HybridDecryptor().Decrypt, ((IHybridDecryptor)recording).Decrypt];

            foreach (var decrypt in forms)
            {
                Assert.ThrowsAny<CryptographicException>(() => decrypt(message, damaged, pqc));
                Assert.Throws<ObjectDisposedException>(() => decrypt(message, disposed, pqc));
            }

            vault.Dispose();

            Assert.All(forms, decrypt => Assert.Throws<ObjectDisposedException>(() => decrypt(message, orphan, pqc)));
            Assert.Equal(0, pqc.Reads);
            Assert.Null(recording.KeyArrays);
        }

        [Fact]
        public void MissingArguments_Should_BeRefused_BeforeASecretIsRead()
        {
            // Arrange
            var message = Message("EC");
            var key = new RecordingSecret(EcKeys.Value.Private.Content);
            var library = new HybridDecryptor();

            // Act, Assert: the class of the library, and the body of the interface
            foreach (var decrypt in new Func<IHybridCiphertext, ISecret, ISecret, byte[]>[] { library.Decrypt, ((IHybridDecryptor)new RecordingHybridDecryptor()).Decrypt })
            {
                Assert.Equal("hybridCiphertext", Assert.Throws<ArgumentNullException>(() => decrypt(null, key, key)).ParamName);
                Assert.Equal("classicalPrivateKey", Assert.Throws<ArgumentNullException>(() => decrypt(message, null, key)).ParamName);
                Assert.Equal("pqcPrivateKey", Assert.Throws<ArgumentNullException>(() => decrypt(message, key, null)).ParamName);
            }

            Assert.Equal(0, key.Reads);
        }
    }
}
