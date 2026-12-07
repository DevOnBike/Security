using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Hybrid (classical + post-quantum) envelope encryption:
    /// the KEK is derived from an ephemeral-static ECDH agreement (NIST SP 800-56A)
    /// combined with an ML-KEM encapsulation (FIPS 203), concatenated and fed through
    /// a KDF as recommended by NIST SP 800-56C Rev. 2 for hybrid shared secrets.
    /// Data and DEK are protected with AES-256-GCM (NIST SP 800-38D).
    /// </summary>
    public class PqcEnvelopedCryptoService : IPqcEnvelopedCryptoService
    {
        private readonly IAsymmetricKeyPair _classicKeyPair;
        private readonly IAsymmetricKeyPair _pqcKeyPair;
        private readonly IKeyDerivationFunction _kdf;
        private readonly IEncapsulation _encapsulation;
        private readonly IRandom _random;

        public PqcEnvelopedCryptoService(
            IAsymmetricKeyPair classicKeyPair,
            IAsymmetricKeyPair pqcKeyPair,
            IKeyDerivationFunction kdf,
            IEncapsulation encapsulation,
            IRandom random)
        {
            _classicKeyPair = classicKeyPair;
            _pqcKeyPair = pqcKeyPair;
            _kdf = kdf;
            _encapsulation = encapsulation;
            _random = random;
        }

        public PqcEnvelopedEncryptedData Encrypt(byte[] toEncrypt, byte[] aad)
        {
            // 1. Generate a new, random Data Encryption Key (DEK) for this session.
            var dek = GenerateDataEncryptionKey();

            // 2. Create a hybrid Key Encryption Key (KEK) to wrap the DEK.
            var (kek, pqcEncapsulation, classicalEncapsulation) = CreateKeyWrappingKeyForEncryption();

            try
            {
                // 3. Wrap the DEK with the KEK.
                var (wrappedDek, kekNonce, tag1) = Encrypt(kek, dek, aad);

                // 4. Encrypt the actual data using the original DEK.
                var (encrypted, dataNonce, tag2) = Encrypt(dek, toEncrypt, aad);

                return new PqcEnvelopedEncryptedData
                {
                    Encrypted = encrypted,
                    DataNonce = dataNonce,
                    DataTag = tag2,
                    Encapsulation = pqcEncapsulation,
                    ClassicalEncapsulation = classicalEncapsulation,
                    KekNonce = kekNonce,
                    KekTag = tag1,
                    WrappedDek = wrappedDek,
                    Aad = aad
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dek);
                CryptographicOperations.ZeroMemory(kek);
            }
        }

        public byte[] Decrypt(PqcEnvelopedEncryptedData encrypted)
        {
            // 1. Regenerate the KEK from the private master keys and the stored encapsulations.
            var kek = CreateKeyWrappingKeyForDecryption(encrypted.Encapsulation, encrypted.ClassicalEncapsulation);
            byte[] dek = null;

            try
            {
                // 2. Decrypt the wrapped DEK to recover the original Data Encryption Key.
                dek = Decrypt(kek, encrypted.WrappedDek, encrypted.KekNonce, encrypted.KekTag, encrypted.Aad);

                // 3. Decrypt the main ciphertext using the recovered DEK.
                return Decrypt(dek, encrypted.Encrypted, encrypted.DataNonce, encrypted.DataTag, encrypted.Aad);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);

                if (dek != null)
                {
                    CryptographicOperations.ZeroMemory(dek);
                }
            }
        }

        /// <summary>
        /// Derives the hybrid KEK for encryption. The classical half uses ephemeral-static ECDH:
        /// a fresh ephemeral EC key pair is generated per message and agreed against the
        /// recipient's static public key; the ephemeral public key is returned as the
        /// classical encapsulation. The PQC half is an ML-KEM encapsulation.
        /// </summary>
        protected virtual (byte[] wrappingKey, byte[] pqcEncapsulation, byte[] classicalEncapsulation)
            CreateKeyWrappingKeyForEncryption()
        {
            // Classical secret: ephemeral-static ECDH against the static public key.
            var staticPublic = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(_classicKeyPair.Public.Content);
            var ephemeral = GenerateEphemeralKeyPair(staticPublic.Parameters);

            var agreement = new ECDHBasicAgreement();
            agreement.Init(ephemeral.Private);

            var agreementValue = agreement.CalculateAgreement(staticPublic);
            var classicSecret = BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(), agreementValue);

            var ephemeralPublicKey = SubjectPublicKeyInfoFactory
                .CreateSubjectPublicKeyInfo(ephemeral.Public)
                .GetDerEncoded();

            // PQC secret: encapsulate against the static ML-KEM public key.
            var encapsulationResult = _encapsulation.Encapsulate(_pqcKeyPair.Public);
            var pqcSecret = encapsulationResult.SharedSecret;

            var derivedKey = CombineAndDerive(classicSecret, pqcSecret);

            return (derivedKey, encapsulationResult.Encapsulation, ephemeralPublicKey);
        }

        /// <summary>
        /// Recreates the hybrid KEK for decryption from the static private keys and
        /// the stored encapsulations (ML-KEM ciphertext + ephemeral EC public key).
        /// </summary>
        protected virtual byte[] CreateKeyWrappingKeyForDecryption(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
        {
            // Recreate the classical secret: static private key + ephemeral public key.
            var staticPrivate = PrivateKeyFactory.CreateKey(_classicKeyPair.Private.Content);
            var ephemeralPublic = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(classicalEncapsulation);

            var agreement = new ECDHBasicAgreement();
            agreement.Init(staticPrivate);

            var agreementValue = agreement.CalculateAgreement(ephemeralPublic);
            var classicSecret = BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(), agreementValue);

            // Recreate the PQC secret by decapsulating the stored blob.
            var pqcSecret = _encapsulation.Decapsulate(_pqcKeyPair.Private, pqcEncapsulation);

            return CombineAndDerive(classicSecret, pqcSecret);
        }

        /// <summary>
        /// NIST SP 800-56C Rev. 2 hybrid construction: Z' = Z_classic || Z_pqc fed into an approved KDF.
        /// </summary>
        private byte[] CombineAndDerive(byte[] classicSecret, byte[] pqcSecret)
        {
            var combinedKey = new byte[classicSecret.Length + pqcSecret.Length];

            Buffer.BlockCopy(classicSecret, 0, combinedKey, 0, classicSecret.Length);
            Buffer.BlockCopy(pqcSecret, 0, combinedKey, classicSecret.Length, pqcSecret.Length);

            try
            {
                return DeriveKey(combinedKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combinedKey);
                CryptographicOperations.ZeroMemory(classicSecret);
                CryptographicOperations.ZeroMemory(pqcSecret);
            }
        }

        protected virtual Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair GenerateEphemeralKeyPair(
            ECDomainParameters domainParameters)
        {
            var generator = new ECKeyPairGenerator();

            generator.Init(new ECKeyGenerationParameters(domainParameters, RecommendedSecureRandom.Instance));

            return generator.GenerateKeyPair();
        }

        // NIST SP 800-38D specifies AES-GCM for authenticated encryption.
        private (byte[] encrypted, byte[] nonce, byte[] tag) Encrypt(byte[] key, byte[] toEncrypt, byte[] aad)
        {
            var nonce = GenerateRandomBytes(12);
            var encrypted = new byte[toEncrypt.Length];

            using var aesGcm = CreateAesGcm(key);

            var tag = new byte[AesGcm.TagByteSizes.MaxSize];

            aesGcm.Encrypt(nonce, toEncrypt, encrypted, tag, aad);

            return (encrypted, nonce, tag);
        }

        private static byte[] Decrypt(byte[] key, byte[] encrypted, byte[] nonce, byte[] tag, byte[] aad)
        {
            var decryptedBytes = new byte[encrypted.Length];

            using var aesGcm = CreateAesGcm(key);

            aesGcm.Decrypt(nonce, encrypted, tag, decryptedBytes, aad);

            return decryptedBytes;
        }

        private static AesGcm CreateAesGcm(byte[] key)
        {
            return new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        }

        protected virtual byte[] DeriveKey(byte[] data)
        {
            return _kdf.DeriveKey(data, 32, "HybridKey"u8, "HybridContext"u8);
        }

        protected virtual byte[] GenerateDataEncryptionKey()
        {
            return GenerateRandomBytes(32); // 256-bit AES key
        }

        protected virtual byte[] GenerateRandomBytes(int size)
        {
            var bytes = new byte[size];

            _random.Fill(bytes);

            return bytes;
        }
    }
}
