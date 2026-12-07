using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests.Pqc
{
    public class PqcEnvelopeEncryptionTests
    {
        [Fact]
        [Experimental("SYSLIB5006")]
        public void ShouldEncryptAndDecryptOwnData_UsingPqcEnvelopeEncryptionFinal()
        {
            // ARRANGE: One-time setup and data definition
            var originalPlaintext = "My data must be safe from quantum computers, haha";
            var toEncrypt = Encoding.UTF8.GetBytes(originalPlaintext);
            var aad = "some_id"u8.ToArray();

            var classicKeyPair = GenerateEcKeyPair();
            var pqcKeyPair = GenerateKyberKeyPair();
            var kdf = CreateKdf();
            var encapsulation = new MlKemEncapsulation();
            var random = new DefaultRandom();
            var service = new PqcEnvelopedCryptoService(classicKeyPair, pqcKeyPair, kdf, encapsulation, random);

            // ACT: ENCRYPTION FLOW 🔒
            var encrypted = service.Encrypt(toEncrypt, aad);
            Assert.NotNull(encrypted);

            // ACT: DECRYPTION FLOW 🔓
            var decrypted = service.Decrypt(encrypted);

            // ASSERT
            Assert.Equal(toEncrypt, decrypted);
        }
        
        [Fact]
        [Experimental("SYSLIB5006")]
        public void ShouldEncryptAndDecryptOwnData_UsingPqcEnvelopeEncryption()
        {
            // ARRANGE: One-time setup and data definition

            // 1. Generate long-term master key pairs.
            //    In a real app, these would be generated once and stored securely.
            var ecMasterKeyPair = GenerateEcKeyPair();
            var kyberMasterKeyPair = GenerateKyberKeyPair();

            // 2. Define the data to be encrypted.
            var originalPlaintext = "My data must be safe from quantum computers, haha";
            var toEncrypt = Encoding.UTF8.GetBytes(originalPlaintext);

            // ACT: ENCRYPTION FLOW 🔒

            // 1. Generate a new, random Data Encryption Key (DEK) for this session.
            var dataEncryptionKey = GenerateRandomBytes(32); // 256-bit AES key

            // 2. Create a hybrid Key Encryption Key (KEK) to wrap the DEK.
            var (keyEncryptionKey, encapsulation) =
                CreateKeyWrappingKey_ForEncryption(ecMasterKeyPair, kyberMasterKeyPair.Public);

            // 3. Wrap the DEK with the KEK.
            var (wrappedDek, kekNonce, tag1) = EncryptPayload(keyEncryptionKey, dataEncryptionKey);

            // 4. Encrypt the actual data using the original DEK.
            var (ciphertext, dataNonce, tag2) = EncryptPayload(dataEncryptionKey, toEncrypt);

            // At this point, you would store:
            // - ciphertext
            // - wrappedDek
            // - encapsulation
            // - kekNonce
            // - dataNonce
            // You discard the original dataEncryptionKey and keyEncryptionKey.

            // ACT: DECRYPTION FLOW 🔓

            // 1. Regenerate the KEK using your private master keys and the stored encapsulation data.
            var regeneratedKek = CreateKeyWrappingKey_ForDecryption(
                ecMasterKeyPair,
                kyberMasterKeyPair.Private,
                encapsulation);

            // 2. Decrypt the wrapped DEK to recover the original Data Encryption Key.
            var recoveredDek = DecryptPayload(regeneratedKek, wrappedDek, kekNonce, tag1);

            // 3. Decrypt the main ciphertext using the recovered DEK.
            var decryptedPayloadBytes = DecryptPayload(recoveredDek, ciphertext, dataNonce, tag2);
            var decryptedPlaintext = Encoding.UTF8.GetString(decryptedPayloadBytes);

            // ASSERT
            // First, prove the key was recovered correctly.
            Assert.Equal(dataEncryptionKey, recoveredDek);

            // Finally, prove the data was recovered correctly.
            Assert.Equal(originalPlaintext, decryptedPlaintext);
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void GenerateKeyPairByMicrosoft_ShouldWorkOrThrowException()
        {
            // Platform support is runtime-dependent (Windows CNG, Linux OpenSSL 3.5+),
            // so branch on the API's own capability flag, not the OS.
            if (System.Security.Cryptography.MLKem.IsSupported)
            {
                Assert.NotNull(new MicrosoftMlKemKeysGenerator().GenerateKeyPair());
            }
            else
            {
                Assert.Throws<PlatformNotSupportedException>(() => new MicrosoftMlKemKeysGenerator().GenerateKeyPair());
            }
        }
        
        // --- Cryptographic Helper Methods ---

        // NIST FIPS 186 specifies approved Elliptic Curves. P-256 is a standard choice.
        private IAsymmetricKeyPair GenerateEcKeyPair()
        {
            var generator = new EcdhKeysGenerator();
            return generator.GenerateKeyPair();
        }

        // NIST FIPS 203 standardizes CRYSTALS-Kyber as ML-KEM.
        [Experimental("SYSLIB5006")]
        private IAsymmetricKeyPair GenerateKyberKeyPair()
        {
            var generator = new MlKemKeysGenerator();
            return generator.GenerateKeyPair();
        }

        private byte[] GenerateRandomBytes(int size)
        {
            var bytes = new byte[size];
            new SecureRandom().NextBytes(bytes);
            return bytes;
        }

        // NIST SP 800-56C recommends combining secrets from different schemes using a KDF.
        // A cryptographic hash function like SHA-384 is a simple and effective KDF.
        private (byte[] WrappingKey, byte[] Encapsulation) CreateKeyWrappingKey_ForEncryption(
            IAsymmetricKeyPair classicKeyPair,
            IAsymmetricPublicKey kyberPublicKey)
        {
            // Classical Secret: Perform ECDH with your own key pair.
            var pk = PrivateKeyFactory.CreateKey(classicKeyPair.Private.Content);
            var ecAgreement = new ECDHBasicAgreement();

            ecAgreement.Init(pk);

            var pub = PublicKeyFactory.CreateKey(classicKeyPair.Public.Content);
            var agreementValue = ecAgreement.CalculateAgreement(pub);
            var ecSecret = BigIntegers.AsUnsignedByteArray(ecAgreement.GetFieldSize(), agreementValue);

            // PQC Secret: Encapsulate a secret against your own public Kyber key.
            var kemGenerator = CreateEncapsulation();
            var encapsulationResult = kemGenerator.Encapsulate(kyberPublicKey);
            var kyberSecret = encapsulationResult.SharedSecret;

            // Combine both secrets to derive the final wrapping key.
            var kdf = CreateKdf();
            var combinedKey = new byte[ecSecret.Length + kyberSecret.Length];

            Buffer.BlockCopy(ecSecret, 0, combinedKey, 0, ecSecret.Length);
            Buffer.BlockCopy(kyberSecret, 0, combinedKey, ecSecret.Length, kyberSecret.Length);

            var derivedKey = kdf.DeriveKey(
                combinedKey,
                32, // 32 bytes for AES-256
                "HybridKey"u8, // Label
                "HybridContext"u8); // Context

            return (derivedKey, encapsulationResult.Encapsulation);
        }

        private byte[] CreateKeyWrappingKey_ForDecryption(
            IAsymmetricKeyPair ecKeyPair,
            IAsymmetricPrivateKey kyberPrivateKey,
            byte[] encapsulation)
        {
            // Recreate the classical secret.
            var ecAgreement = new ECDHBasicAgreement();
            var pk = PrivateKeyFactory.CreateKey(ecKeyPair.Private.Content);
            ecAgreement.Init(pk);

            var pub = PublicKeyFactory.CreateKey(ecKeyPair.Public.Content);
            var agreementValue = ecAgreement.CalculateAgreement(pub);
            var ecSecret = BigIntegers.AsUnsignedByteArray(ecAgreement.GetFieldSize(), agreementValue);

            // Recreate the PQC secret by decapsulating the stored blob.
            var kemGenerator = CreateEncapsulation();
            var kyberSecret = kemGenerator.Decapsulate(kyberPrivateKey, encapsulation);

            // Combine secrets in the exact same way to get the same final key.
            var kdf = CreateKdf();
            var combinedKey = new byte[ecSecret.Length + kyberSecret.Length];

            Buffer.BlockCopy(ecSecret, 0, combinedKey, 0, ecSecret.Length);
            Buffer.BlockCopy(kyberSecret, 0, combinedKey, ecSecret.Length, kyberSecret.Length);

            return kdf.DeriveKey(
                combinedKey,
                32, // 32 bytes for AES-256
                "HybridKey"u8, // Label
                "HybridContext"u8); // Context
        }

        // NIST SP 800-38D specifies AES-GCM for authenticated encryption.
        private (byte[] Ciphertext, byte[] Nonce, byte[] Tag) EncryptPayload(byte[] key, byte[] plaintext)
        {
            var nonce = GenerateRandomBytes(12); // GCM recommended nonce size is 96 bits.
            var ciphertext = new byte[plaintext.Length];

            // Updated constructor to specify the tag size explicitly
            using var aesGcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize); // Specify tag size explicitly

            var tag = new byte[AesGcm.TagByteSizes.MaxSize]; // 16 bytes

            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);

            return (ciphertext, nonce, tag);
        }

        private byte[] DecryptPayload(byte[] key, byte[] ciphertext, byte[] nonce, byte[] tag)
        {
            var decryptedBytes = new byte[ciphertext.Length];

            using var aesGcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize); // Specify tag size explicitly

            aesGcm.Decrypt(nonce, ciphertext, tag, decryptedBytes);

            return decryptedBytes;
        }

        private static IEncapsulation CreateEncapsulation()
        {
            return new MlKemEncapsulation();
        }

        private static IKeyDerivationFunction CreateKdf()
        {
            return new Sp800108HmacCounterKeyDerivationFunction();
        }
    }
}