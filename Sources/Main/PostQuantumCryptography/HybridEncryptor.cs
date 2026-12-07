using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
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
    /// </summary>
    public class HybridEncryptor : IHybridEncryptor
    {
        internal const int KeySizeInBytes = 32;
        internal const int NonceSizeInBytes = 12;
        internal const int TagSizeInBytes = 16;
        internal static readonly byte[] KdfInfo = "DevOnBike.Heimdall.HybridEncryption.v1"u8.ToArray();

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

            var pqcResult = _encapsulator.Encapsulate(pqcPublicKey);

            using var key = SafeByteArray.Create(KeySizeInBytes);

            DeriveKey(classicalSecret, pqcResult.SharedSecret, key);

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
        /// SP 800-56C Rev. 2 combiner: Z' = Z_classical || Z_pqc fed into HKDF-SHA256.
        /// Zeroes both input secrets and the concatenation before returning.
        /// </summary>
        internal static void DeriveKey(byte[] classicalSecret, byte[] pqcSecret, Span<byte> key)
        {
            using var combined = SafeByteArray.Create(classicalSecret.Length + pqcSecret.Length);

            Span<byte> combinedSpan = combined;

            classicalSecret.CopyTo(combinedSpan);
            pqcSecret.CopyTo(combinedSpan[classicalSecret.Length..]);

            try
            {
                HKDF.DeriveKey(HashAlgorithmName.SHA256, combinedSpan, key, salt: default, info: KdfInfo);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(classicalSecret);
                CryptographicOperations.ZeroMemory(pqcSecret);
            }
        }
    }
}
