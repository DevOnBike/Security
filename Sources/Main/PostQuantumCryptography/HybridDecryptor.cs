using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Counterpart of <see cref="HybridEncryptor"/>: recovers both shared secrets
    /// (classical agreement with the sender's ephemeral key, KEM decapsulation),
    /// re-derives the AES-256-GCM key per SP 800-56C Rev. 2 and opens the payload.
    /// </summary>
    public class HybridDecryptor : IHybridDecryptor
    {
        private readonly IKeyDecapsulator _decapsulator;

        public HybridDecryptor(IKeyDecapsulator decapsulator)
        {
            _decapsulator = decapsulator;
        }

        public HybridDecryptor() : this(new MlKemEncapsulation())
        {
        }

        /// <inheritdoc />
        public byte[] Decrypt(
            IHybridCiphertext hybridCiphertext,
            IAsymmetricPrivateKey classicalPrivateKey,
            IAsymmetricPrivateKey pqcPrivateKey)
        {
            var classicalSecret = HybridKeyAgreement.Agree(
                classicalPrivateKey.Content, hybridCiphertext.ClassicalEncapsulation);

            var pqcSecret = _decapsulator.Decapsulate(pqcPrivateKey, hybridCiphertext.PqcEncapsulation);

            using var key = SafeByteArray.Create(HybridEncryptor.KeySizeInBytes);

            HybridEncryptor.DeriveKey(classicalSecret, pqcSecret, key);

            var ciphertext = hybridCiphertext.Ciphertext;
            var cipherLength = ciphertext.Length - HybridEncryptor.TagSizeInBytes;

            if (cipherLength < 0)
            {
                throw new CryptographicException("Ciphertext is shorter than the authentication tag.");
            }

            var plaintext = new byte[cipherLength];

            using var aes = new AesGcm(key, HybridEncryptor.TagSizeInBytes);

            aes.Decrypt(
                hybridCiphertext.Nonce,
                ciphertext.AsSpan(0, cipherLength),
                ciphertext.AsSpan(cipherLength, HybridEncryptor.TagSizeInBytes),
                plaintext);

            return plaintext;
        }
    }
}
