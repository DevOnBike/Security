using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Hybrid (classical + post-quantum) envelope encryption:
    /// the KEK is derived from an ephemeral-static ECDH agreement (NIST SP 800-56A)
    /// combined with an ML-KEM encapsulation (FIPS 203), concatenated and fed through
    /// a KDF as recommended by NIST SP 800-56C Rev. 2 for hybrid shared secrets.
    /// Data and DEK are protected with AES-256-GCM (NIST SP 800-38D).
    /// <para>
    /// Since 11.2.0 the KEK is bound to both encapsulations (they go into the KDF context), so an envelope whose
    /// ephemeral key was re-encoded or otherwise altered no longer opens. Envelopes written by 11.2.0 and later cannot
    /// be read by earlier versions. Envelopes written by earlier versions are still read, by a second attempt with the
    /// earlier derivation, unless <c>acceptLegacyKeyDerivation</c> is <c>false</c>; that attempt cannot open an envelope
    /// of 11.2.0 or later, whose DEK is wrapped under the bound key.
    /// </para>
    /// <para>
    /// For a subclass written before 11.2.0: new envelopes are made and opened through
    /// <see cref="DeriveKey(byte[], byte[])"/>, <see cref="CreateKeyWrappingKeyForEncryption"/> and
    /// <see cref="CreateKeyWrappingKeyForDecryption"/>; <see cref="DeriveKey(byte[])"/> and
    /// <see cref="CreateLegacyKeyWrappingKeyForDecryption"/> only read earlier envelopes. A subclass that changes how the
    /// key is derived must override both <c>DeriveKey</c> overloads, and one that changes how the secrets are recovered
    /// (a private key that is not in memory, for example) must override both <c>Create…ForDecryption</c> methods.
    /// An override of <see cref="CreateKeyWrappingKeyForDecryption"/> must return the key bound to both encapsulations,
    /// or the service cannot open what it writes.
    /// </para>
    /// </summary>
    public class PqcEnvelopedCryptoService : IPqcEnvelopedCryptoService
    {
        private static readonly byte[] BoundContextLabel = "HybridContext.v2"u8.ToArray();

        private readonly IAsymmetricKeyPair _classicKeyPair;
        private readonly IAsymmetricKeyPair _pqcKeyPair;
        private readonly IKeyDerivationFunction _kdf;
        private readonly IEncapsulation _encapsulation;
        private readonly IRandom _random;
        private readonly bool _acceptLegacyKeyDerivation;

        public PqcEnvelopedCryptoService(
            IAsymmetricKeyPair classicKeyPair,
            IAsymmetricKeyPair pqcKeyPair,
            IKeyDerivationFunction kdf,
            IEncapsulation encapsulation,
            IRandom random)
            : this(classicKeyPair, pqcKeyPair, kdf, encapsulation, random, acceptLegacyKeyDerivation: true)
        {
        }

        /// <param name="classicKeyPair">The static EC key pair of the recipient.</param>
        /// <param name="pqcKeyPair">The static KEM key pair of the recipient.</param>
        /// <param name="kdf">The key derivation function for the KEK.</param>
        /// <param name="encapsulation">The KEM.</param>
        /// <param name="random">Source of nonces and of the DEK.</param>
        /// <param name="acceptLegacyKeyDerivation">
        /// <c>false</c> refuses envelopes written before 11.2.0, whose KEK was not bound to the encapsulations
        /// (one such message has several valid envelopes). Turn it off once no such envelope is left.
        /// </param>
        public PqcEnvelopedCryptoService(
            IAsymmetricKeyPair classicKeyPair,
            IAsymmetricKeyPair pqcKeyPair,
            IKeyDerivationFunction kdf,
            IEncapsulation encapsulation,
            IRandom random,
            bool acceptLegacyKeyDerivation)
        {
            _classicKeyPair = classicKeyPair;
            _pqcKeyPair = pqcKeyPair;
            _kdf = kdf;
            _encapsulation = encapsulation;
            _random = random;
            _acceptLegacyKeyDerivation = acceptLegacyKeyDerivation;
        }

        public PqcEnvelopedEncryptedData Encrypt(byte[] toEncrypt, byte[] aad)
        {
            // 1. Generate a new, random Data Encryption Key (DEK) for this session.
            var dek = GenerateDataEncryptionKey();
            byte[]? kek = null;

            try
            {
                // 2. Create a hybrid Key Encryption Key (KEK) to wrap the DEK. Inside the try: the DEK exists already.
                (kek, var pqcEncapsulation, var classicalEncapsulation) = CreateKeyWrappingKeyForEncryption();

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
            ArgumentNullException.ThrowIfNull(encrypted);

            // The object comes out of a deserializer, and a field that the sender left out is null there. Before a
            // secret exists. (A missing wrapped key is refused below with the wrong lengths; a missing encapsulation,
            // nonce or tag is refused by the step that reads it.)
            InvalidCiphertextException.ThrowIfNoEncryptedData(encrypted.Encrypted is null);

            // 1. Regenerate the KEK from the private master keys and the stored encapsulations.
            var kek = CreateKeyWrappingKeyForDecryption(encrypted.Encapsulation, encrypted.ClassicalEncapsulation);
            byte[]? dek = null;

            try
            {
                // The length of the wrapped DEK comes from the envelope. Only a key length of AES can be genuine. Any
                // other length is refused here, before a buffer of that length is allocated for the key and before a
                // second key agreement for the earlier derivation. The exception type is the one such an envelope
                // always had.
                if (encrypted.WrappedDek?.Length is not (16 or 24 or 32))
                {
#pragma warning disable HMD016 // the platform raises this type for a changed wrapped key, a wrong length must look the same, and the type is sealed
                    throw new AuthenticationTagMismatchException("The wrapped key of the envelope does not have a key length of AES.");
#pragma warning restore HMD016
                }

                // 2. Decrypt the wrapped DEK to recover the original Data Encryption Key.
                try
                {
                    dek = Decrypt(kek, encrypted.WrappedDek, encrypted.KekNonce, encrypted.KekTag, encrypted.Aad, secret: true);
                }
                catch (AuthenticationTagMismatchException) when (_acceptLegacyKeyDerivation)
                {
                    // not an envelope of 11.2.0 or later (or not a genuine one): try the KEK earlier versions derived
                    CryptographicOperations.ZeroMemory(kek);

                    kek = CreateLegacyKeyWrappingKeyForDecryption(encrypted.Encapsulation, encrypted.ClassicalEncapsulation);
                    dek = Decrypt(kek, encrypted.WrappedDek, encrypted.KekNonce, encrypted.KekTag, encrypted.Aad, secret: true);
                }

                // 3. Decrypt the main ciphertext using the recovered DEK.
                return Decrypt(dek, encrypted.Encrypted, encrypted.DataNonce, encrypted.DataTag, encrypted.Aad, secret: false);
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

            var classicSecret = HybridKeyAgreement.AgreeEc(ephemeral.Private, staticPublic);
            byte[]? pqcSecret = null;

            try
            {
                var ephemeralPublicKey = SubjectPublicKeyInfoFactory
                    .CreateSubjectPublicKeyInfo(ephemeral.Public)
                    .GetDerEncoded();

                // PQC secret: encapsulate against the static ML-KEM public key.
                var encapsulationResult = _encapsulation.Encapsulate(_pqcKeyPair.Public);

                pqcSecret = encapsulationResult.SharedSecret;

                var context = HybridKeyAgreement.BindingInfo(BoundContextLabel, ephemeralPublicKey, encapsulationResult.Encapsulation);
                var derivedKey = CombineAndDerive(classicSecret, pqcSecret, context); // wipes both secrets

                return (derivedKey, encapsulationResult.Encapsulation, ephemeralPublicKey);
            }
            catch
            {
                // a step before the derivation failed (for example the encapsulation): the secrets exist already
                CryptographicOperations.ZeroMemory(classicSecret);
                CryptographicOperations.ZeroMemory(pqcSecret);

                throw;
            }
        }

        /// <summary>
        /// Recreates the hybrid KEK for decryption from the static private keys and
        /// the stored encapsulations (ML-KEM ciphertext + ephemeral EC public key).
        /// The KEK is bound to both encapsulations.
        /// </summary>
        protected virtual byte[] CreateKeyWrappingKeyForDecryption(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
        {
            // before the secrets exist, so that nothing secret is left behind when an encapsulation is missing
            var context = HybridKeyAgreement.BindingInfo(BoundContextLabel, classicalEncapsulation ?? [], pqcEncapsulation ?? []);

            // an envelope from outside can lack an encapsulation; the key agreement and the decapsulation refuse it
            var (classicSecret, pqcSecret) = RecoverSecrets(pqcEncapsulation!, classicalEncapsulation!);

            return CombineAndDerive(classicSecret, pqcSecret, context);
        }

        /// <summary>
        /// The KEK as versions before 11.2.0 derived it: from the two secrets only, through <see cref="DeriveKey(byte[])"/>.
        /// Called only for an envelope that the bound key does not open, and only when earlier envelopes are accepted.
        /// A subclass that overrides <see cref="CreateKeyWrappingKeyForDecryption"/> to recover the secrets in another
        /// way must override this method too, or earlier envelopes are opened with the keys held by the base class.
        /// </summary>
        protected virtual byte[] CreateLegacyKeyWrappingKeyForDecryption(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
        {
            var (classicSecret, pqcSecret) = RecoverSecrets(pqcEncapsulation, classicalEncapsulation);

            return CombineAndDerive(classicSecret, pqcSecret, context: null);
        }

        private (byte[] classicSecret, byte[] pqcSecret) RecoverSecrets(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
        {
            // Classical secret: static private key + the ephemeral public key of the envelope. The ephemeral key is
            // hostile input; whatever is wrong with it surfaces as CryptographicException (see HybridKeyAgreement.Agree).
            var classicSecret = HybridKeyAgreement.Agree(_classicKeyPair.Private.Content, classicalEncapsulation);

            try
            {
                // PQC secret: decapsulate the stored blob.
                return (classicSecret, _encapsulation.Decapsulate(_pqcKeyPair.Private, pqcEncapsulation));
            }
            catch
            {
                CryptographicOperations.ZeroMemory(classicSecret);

                throw;
            }
        }

        /// <summary>
        /// NIST SP 800-56C Rev. 2 hybrid construction: Z' = Z_classic || Z_pqc fed into an approved KDF.
        /// With a <paramref name="context"/> the key is bound to it; without one it is the derivation used before 11.2.0.
        /// </summary>
        private byte[] CombineAndDerive(byte[] classicSecret, byte[] pqcSecret, byte[]? context)
        {
            // never moved by the garbage collector, so the wipe below removes the only copy
            var combinedKey = SecretBytes.Allocate(classicSecret.Length + pqcSecret.Length);

            Buffer.BlockCopy(classicSecret, 0, combinedKey, 0, classicSecret.Length);
            Buffer.BlockCopy(pqcSecret, 0, combinedKey, classicSecret.Length, pqcSecret.Length);

            try
            {
#pragma warning disable CS0618 // the earlier derivation is what reads the earlier envelopes
                return context is null ? DeriveKey(combinedKey) : DeriveKey(combinedKey, context);
#pragma warning restore CS0618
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

        // "secret" is true when the result is a key: it then goes into an array that the garbage collector never moves,
        // so that the wipe of the caller removes the only copy. The data of the caller is not put there.
        private static byte[] Decrypt(byte[] key, byte[] encrypted, byte[] nonce, byte[] tag, byte[]? aad, bool secret)
        {
            var decryptedBytes = secret ? SecretBytes.Allocate(encrypted.Length) : new byte[encrypted.Length];

            using var aesGcm = CreateAesGcm(key);

            aesGcm.Decrypt(nonce, encrypted, tag, decryptedBytes, aad);

            return decryptedBytes;
        }

        private static AesGcm CreateAesGcm(byte[] key)
        {
            return new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        }

        /// <summary>
        /// The key derivation used before 11.2.0 (fixed context). Only decryption of earlier envelopes uses it: an
        /// override of this overload alone no longer changes the key of new envelopes.
        /// </summary>
        [Obsolete("Since 11.2.0 new envelopes derive their key with DeriveKey(byte[], byte[]): override that overload too. This one only reads envelopes written before 11.2.0.")]
        protected virtual byte[] DeriveKey(byte[] data)
        {
            return DeriveInPlace(data, "HybridContext"u8);
        }

        /// <summary>
        /// The key derivation since 11.2.0: <paramref name="context"/> carries the hash of both encapsulations
        /// (<see cref="HybridKeyAgreement.BindingInfo"/>), so the key belongs to one envelope.
        /// </summary>
        protected virtual byte[] DeriveKey(byte[] data, byte[] context)
        {
            return DeriveInPlace(data, context);
        }

        /// <summary>The KEK, derived directly into an array that the garbage collector never moves.</summary>
        private byte[] DeriveInPlace(byte[] data, ReadOnlySpan<byte> context)
        {
            var key = SecretBytes.Allocate(32);

            try
            {
                _kdf.DeriveKey(data, key.AsSpan(), "HybridKey"u8, context);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(key);

                throw;
            }

            return key;
        }

        /// <summary>
        /// A new data encryption key of 256 bits. The bytes come from <see cref="GenerateRandomBytes"/>; they are moved
        /// into an array that the garbage collector never moves, and the array they came in is wiped.
        /// </summary>
        protected virtual byte[] GenerateDataEncryptionKey()
        {
            return SecretBytes.Own(GenerateRandomBytes(32)); // 256-bit AES key
        }

        protected virtual byte[] GenerateRandomBytes(int size)
        {
            var bytes = new byte[size];

            _random.Fill(bytes);

            return bytes;
        }
    }
}
