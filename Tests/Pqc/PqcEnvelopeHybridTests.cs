using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests pinning the hybrid (ephemeral-static ECDH + ML-KEM) behavior of
    /// <see cref="PqcEnvelopedCryptoService"/>.
    /// </summary>
    public class PqcEnvelopeHybridTests
    {
        [Fact]
        [Experimental("SYSLIB5006")]
        public void Encrypt_Should_ProduceFreshEncapsulations_PerMessage()
        {
            var service = CreateService();
            var data = Encoding.UTF8.GetBytes("payload");
            var aad = "ctx"u8.ToArray();

            var first = service.Encrypt(data, aad);
            var second = service.Encrypt(data, aad);

            // Ephemeral-static ECDH: every message must carry a fresh ephemeral public key,
            // and ML-KEM encapsulations must be unique per message.
            Assert.NotEqual(first.ClassicalEncapsulation, second.ClassicalEncapsulation);
            Assert.NotEqual(first.Encapsulation, second.Encapsulation);
            Assert.NotEqual(first.Encrypted, second.Encrypted);
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decrypt_Should_Fail_WhenClassicalEncapsulationTampered()
        {
            var service = CreateService();
            var data = Encoding.UTF8.GetBytes("payload");
            var aad = "ctx"u8.ToArray();

            var encrypted = service.Encrypt(data, aad);
            var other = service.Encrypt(data, aad);

            // Swap in the ephemeral key from a different message: the derived KEK
            // no longer matches, so unwrapping the DEK must fail authentication.
            var tampered = new DevOnBike.Heimdall.PostQuantumCryptography.Contracts.PqcEnvelopedEncryptedData
            {
                Encrypted = encrypted.Encrypted,
                DataNonce = encrypted.DataNonce,
                DataTag = encrypted.DataTag,
                Encapsulation = encrypted.Encapsulation,
                ClassicalEncapsulation = other.ClassicalEncapsulation,
                KekNonce = encrypted.KekNonce,
                KekTag = encrypted.KekTag,
                WrappedDek = encrypted.WrappedDek,
                Aad = encrypted.Aad
            };

            Assert.ThrowsAny<CryptographicException>(() => service.Decrypt(tampered));
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void EncryptThenDecrypt_Should_Roundtrip()
        {
            var service = CreateService();
            var data = Encoding.UTF8.GetBytes("quantum-safe hybrid envelope roundtrip");
            var aad = "record-42"u8.ToArray();

            var encrypted = service.Encrypt(data, aad);
            var decrypted = service.Decrypt(encrypted);

            Assert.Equal(data, decrypted);
        }

        [Experimental("SYSLIB5006")]
        private static PqcEnvelopedCryptoService CreateService()
        {
            var classic = new EcdhKeysGenerator().GenerateKeyPair();
            var pqc = new MlKemKeysGenerator().GenerateKeyPair();
            var kdf = new Sp800108HmacCounterKeyDerivationFunction();
            var encapsulation = new CrystalsKyberEncapsulation();

            return new PqcEnvelopedCryptoService(classic, pqc, kdf, encapsulation, new DefaultRandom());
        }
    }
}
