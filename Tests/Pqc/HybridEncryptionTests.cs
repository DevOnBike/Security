using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests for the generic hybrid encryptor/decryptor pair:
    /// ephemeral-static classical agreement (EC or X25519) + ML-KEM,
    /// combined per SP 800-56C Rev. 2, payload under AES-256-GCM.
    /// </summary>
    public sealed class HybridEncryptionTests
    {
        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("hybrid classical + post-quantum payload");

        [Fact]
        public void EncryptDecrypt_WithEcdhAndMlKem_Should_Roundtrip()
        {
            var classicalKeys = new EcdhKeysGenerator().GenerateKeyPair();
            var pqcKeys = new MlKemKeysGenerator().GenerateKeyPair();
            var encryptor = new HybridEncryptor();
            var decryptor = new HybridDecryptor();

            var ciphertext = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);
            var decrypted = decryptor.Decrypt(ciphertext, classicalKeys.Private, pqcKeys.Private);

            Assert.Equal(Plaintext, decrypted);
            Assert.NotNull(ciphertext.ClassicalEncapsulation);
            Assert.NotNull(ciphertext.PqcEncapsulation);
            Assert.Equal(12, ciphertext.Nonce.Length);
        }

        [Fact]
        public void EncryptDecrypt_WithX25519AndMlKem_Should_Roundtrip()
        {
            var classicalKeys = new X25519KeysGenerator().GenerateKeyPair();
            var pqcKeys = new MlKemKeysGenerator().GenerateKeyPair();
            var encryptor = new HybridEncryptor();
            var decryptor = new HybridDecryptor();

            var ciphertext = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);
            var decrypted = decryptor.Decrypt(ciphertext, classicalKeys.Private, pqcKeys.Private);

            Assert.Equal(Plaintext, decrypted);
        }

        [Fact]
        public void Encrypt_Should_ProduceFreshEncapsulationsPerMessage()
        {
            var classicalKeys = new EcdhKeysGenerator().GenerateKeyPair();
            var pqcKeys = new MlKemKeysGenerator().GenerateKeyPair();
            var encryptor = new HybridEncryptor();

            var first = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);
            var second = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);

            // a repeated ephemeral key or encapsulation would mean secrets are being reused
            Assert.NotEqual(first.ClassicalEncapsulation, second.ClassicalEncapsulation);
            Assert.NotEqual(first.PqcEncapsulation, second.PqcEncapsulation);
            Assert.NotEqual(first.Nonce, second.Nonce);
        }

        [Fact]
        public void Decrypt_Should_Fail_ForTamperedCiphertext()
        {
            var classicalKeys = new EcdhKeysGenerator().GenerateKeyPair();
            var pqcKeys = new MlKemKeysGenerator().GenerateKeyPair();
            var encryptor = new HybridEncryptor();
            var decryptor = new HybridDecryptor();

            var ciphertext = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);

            ciphertext.Ciphertext[0] ^= 0xFF;

            Assert.ThrowsAny<CryptographicException>(() =>
                decryptor.Decrypt(ciphertext, classicalKeys.Private, pqcKeys.Private));
        }

        [Fact]
        public void Decrypt_Should_Fail_ForWrongClassicalKey()
        {
            var classicalKeys = new EcdhKeysGenerator().GenerateKeyPair();
            var otherClassicalKeys = new EcdhKeysGenerator().GenerateKeyPair();
            var pqcKeys = new MlKemKeysGenerator().GenerateKeyPair();
            var encryptor = new HybridEncryptor();
            var decryptor = new HybridDecryptor();

            var ciphertext = encryptor.Encrypt(Plaintext, classicalKeys.Public, pqcKeys.Public);

            Assert.ThrowsAny<CryptographicException>(() =>
                decryptor.Decrypt(ciphertext, otherClassicalKeys.Private, pqcKeys.Private));
        }
    }
}
