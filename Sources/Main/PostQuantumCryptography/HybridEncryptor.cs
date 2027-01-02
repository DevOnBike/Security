using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Hybrid (classical + post-quantum) encryption:
    /// ephemeral-static key agreement (EC or X25519) for the classical part,
    /// a KEM (ML-KEM by default) for the post-quantum part, both shared secrets
    /// combined per NIST SP 800-56C Rev. 2 (Z' = Z_classical || Z_pqc into HKDF-SHA256),
    /// and AES-256-GCM for the payload. The authentication tag is appended to
    /// <c>Ciphertext</c>. Secrets are zeroed after use.
    /// <para>
    /// Since 11.2.0 the derived key is bound to both encapsulations (they go into the HKDF info), so a ciphertext
    /// whose ephemeral key was re-encoded or otherwise altered no longer decrypts. Ciphertexts made by 11.2.0 and
    /// later cannot be read by earlier versions; <see cref="HybridDecryptor"/> still reads the earlier ones.
    /// </para>
    /// </summary>
    public class HybridEncryptor : IHybridEncryptor
    {
        internal const int KeySizeInBytes = 32;
        internal const int NonceSizeInBytes = 12;
        internal const int TagSizeInBytes = 16;
        /// <summary>HKDF info of the key derivation used up to 11.1.0: the two secrets only, not bound to the ciphertext.</summary>
        internal static readonly byte[] LegacyKdfInfo = "DevOnBike.Heimdall.HybridEncryption.v1"u8.ToArray();

        /// <summary>Label of the HKDF info since 11.2.0; the hash of both encapsulations follows it.</summary>
        internal static readonly byte[] KdfLabel = "DevOnBike.Heimdall.HybridEncryption.v2"u8.ToArray();

        private readonly IKeyEncapsulator _encapsulator;

        public HybridEncryptor(IKeyEncapsulator encapsulator)
        {
            _encapsulator = encapsulator;
        }

        public HybridEncryptor() : this(new MlKemEncapsulation())
        {
        }

        /// <inheritdoc />
        public IHybridCiphertext Encrypt(
            byte[] plaintext,
            IAsymmetricPublicKey classicalPublicKey,
            IAsymmetricPublicKey pqcPublicKey)
        {
            var (classicalSecret, ephemeralPublicKey) = HybridKeyAgreement.Agree(
                classicalPublicKey.Content, RecommendedSecureRandom.Instance);

            using var key = SafeByteArray.Create(KeySizeInBytes);

            IEncapsulationResult? pqcResult = null;

            try
            {
                pqcResult = _encapsulator.Encapsulate(pqcPublicKey);

                DeriveKey(classicalSecret, pqcResult.SharedSecret, ephemeralPublicKey, pqcResult.Encapsulation, key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(classicalSecret);

                if (pqcResult?.SharedSecret is not null)
                {
                    CryptographicOperations.ZeroMemory(pqcResult.SharedSecret);
                }
            }

            var nonce = RandomNumberGenerator.GetBytes(NonceSizeInBytes);
            var ciphertext = new byte[plaintext.Length + TagSizeInBytes];

            using (var aes = new AesGcm(key, TagSizeInBytes))
            {
                aes.Encrypt(
                    nonce,
                    plaintext,
                    ciphertext.AsSpan(0, plaintext.Length),
                    ciphertext.AsSpan(plaintext.Length, TagSizeInBytes));
            }

            return new HybridCiphertext
            {
                ClassicalEncapsulation = ephemeralPublicKey,
                PqcEncapsulation = pqcResult.Encapsulation,
                Ciphertext = ciphertext,
                Nonce = nonce,
            };
        }

        /// <summary>
        /// SP 800-56C Rev. 2 combiner: Z' = Z_classical || Z_pqc fed into HKDF-SHA256, with both encapsulations bound
        /// through the info (<see cref="HybridKeyAgreement.BindingInfo"/>). The caller zeroes the secrets.
        /// </summary>
        internal static void DeriveKey(byte[] classicalSecret, byte[] pqcSecret, byte[] classicalEncapsulation, byte[] pqcEncapsulation, Span<byte> key)
        {
            Derive(classicalSecret, pqcSecret, HybridKeyAgreement.BindingInfo(KdfLabel, classicalEncapsulation, pqcEncapsulation), key);
        }

        /// <summary>The derivation used up to 11.1.0, kept so that <see cref="HybridDecryptor"/> can read what those versions wrote.</summary>
        internal static void DeriveLegacyKey(byte[] classicalSecret, byte[] pqcSecret, Span<byte> key)
        {
            Derive(classicalSecret, pqcSecret, LegacyKdfInfo, key);
        }

        private static void Derive(byte[] classicalSecret, byte[] pqcSecret, byte[] info, Span<byte> key)
        {
            using var combined = SafeByteArray.Create(classicalSecret.Length + pqcSecret.Length);

            Span<byte> combinedSpan = combined;

            classicalSecret.CopyTo(combinedSpan);
            pqcSecret.CopyTo(combinedSpan[classicalSecret.Length..]);

            HKDF.DeriveKey(HashAlgorithmName.SHA256, combinedSpan, key, salt: default, info: info);
        }
    }
}
