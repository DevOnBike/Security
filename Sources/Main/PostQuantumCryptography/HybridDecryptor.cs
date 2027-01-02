using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Counterpart of <see cref="HybridEncryptor"/>: recovers both shared secrets
    /// (classical agreement with the sender's ephemeral key, KEM decapsulation),
    /// re-derives the AES-256-GCM key per SP 800-56C Rev. 2 and opens the payload.
    /// <para>
    /// The key is bound to both encapsulations of the ciphertext, so a ciphertext with an altered encapsulation is
    /// rejected. Ciphertexts written by versions before 11.2.0 were not bound; they are still read, by a second
    /// attempt with the earlier derivation, unless <c>acceptLegacyKeyDerivation</c> is <c>false</c>. The second attempt
    /// cannot be used against a ciphertext of 11.2.0 or later: its payload is encrypted under the bound key, which the
    /// earlier derivation does not produce. A ciphertext that is altered or not for these keys, or whose classical
    /// encapsulation is not a usable public key, raises <see cref="CryptographicException"/>. Not every malformed
    /// ciphertext does: a post-quantum encapsulation or a nonce of the wrong length raises <see cref="ArgumentException"/>.
    /// </para>
    /// </summary>
    public class HybridDecryptor : IHybridDecryptor
    {
        private readonly IKeyDecapsulator _decapsulator;
        private readonly bool _acceptLegacyKeyDerivation;

        public HybridDecryptor(IKeyDecapsulator decapsulator) : this(decapsulator, acceptLegacyKeyDerivation: true)
        {
        }

        /// <param name="decapsulator">The KEM used for the post-quantum half.</param>
        /// <param name="acceptLegacyKeyDerivation">
        /// <c>false</c> refuses ciphertexts written before 11.2.0, whose key was not bound to the encapsulations
        /// (one such message has several valid ciphertexts). Turn it off once no such ciphertext is left.
        /// </param>
        public HybridDecryptor(IKeyDecapsulator decapsulator, bool acceptLegacyKeyDerivation)
        {
            _decapsulator = decapsulator;
            _acceptLegacyKeyDerivation = acceptLegacyKeyDerivation;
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
            ArgumentNullException.ThrowIfNull(hybridCiphertext);
            ArgumentNullException.ThrowIfNull(classicalPrivateKey);
            ArgumentNullException.ThrowIfNull(pqcPrivateKey);

            return DecryptCore(
                hybridCiphertext,
                encapsulation => HybridKeyAgreement.Agree(classicalPrivateKey.Content, encapsulation),
                encapsulation => _decapsulator.Decapsulate(pqcPrivateKey, encapsulation));
        }

        /// <inheritdoc />
        public byte[] Decrypt(
            IHybridCiphertext hybridCiphertext,
            ISecret classicalPrivateKey,
            ISecret pqcPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(hybridCiphertext);
            ArgumentNullException.ThrowIfNull(classicalPrivateKey);
            ArgumentNullException.ThrowIfNull(pqcPrivateKey);

            return DecryptCore(
                hybridCiphertext,
                encapsulation =>
                {
                    using var key = PrivateKeyFromSecret.Open(classicalPrivateKey); // wiped before the KEM opens its key

                    return HybridKeyAgreement.Agree(key.Content, encapsulation);
                },
                encapsulation => _decapsulator.Decapsulate(pqcPrivateKey, encapsulation));
        }

        // The two functions give the classical and the post-quantum shared secret, each from its encapsulation.
        private byte[] DecryptCore(IHybridCiphertext hybridCiphertext, Func<byte[], byte[]> agree, Func<byte[], byte[]> decapsulate)
        {
            // Each field is read one time: the object is an implementation of the caller, and a property can give
            // another value at its next read.
            var classicalEncapsulation = hybridCiphertext.ClassicalEncapsulation;
            var pqcEncapsulation = hybridCiphertext.PqcEncapsulation;
            var ciphertext = hybridCiphertext.Ciphertext;
            var nonce = hybridCiphertext.Nonce;

            // The object comes out of a deserializer, and a field that the sender left out is null there. Before a
            // secret exists: a missing payload is the shortest payload, and it gets the answer of a short one. (A
            // missing encapsulation or nonce is refused by the step that reads it, with the type that the interface
            // states for a wrong length.)
            if (ciphertext is null)
            {
                throw new CryptographicException("The payload of the ciphertext is missing.");
            }

            var classicalSecret = agree(classicalEncapsulation);

            byte[]? pqcSecret = null;

            try
            {
                pqcSecret = decapsulate(pqcEncapsulation);

                using var key = SafeByteArray.Create(HybridEncryptor.KeySizeInBytes);

                HybridEncryptor.DeriveKey(classicalSecret, pqcSecret, classicalEncapsulation, pqcEncapsulation, key);

                var cipherLength = ciphertext.Length - HybridEncryptor.TagSizeInBytes;

                if (cipherLength < 0)
                {
                    throw new CryptographicException("Ciphertext is shorter than the authentication tag.");
                }

                // one buffer for both attempts: a forged ciphertext must not cost a second allocation of its size
                var plaintext = new byte[cipherLength];

                try
                {
                    Open(ciphertext, nonce, key, plaintext);
                }
                catch (AuthenticationTagMismatchException) when (_acceptLegacyKeyDerivation)
                {
                    // not a ciphertext of 11.2.0 or later (or not a genuine one): try the derivation earlier versions used
                    HybridEncryptor.DeriveLegacyKey(classicalSecret, pqcSecret, key);

                    Open(ciphertext, nonce, key, plaintext);
                }

                return plaintext;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(classicalSecret);

                if (pqcSecret is not null)
                {
                    CryptographicOperations.ZeroMemory(pqcSecret);
                }
            }
        }

        private static void Open(byte[] ciphertext, byte[] nonce, ReadOnlySpan<byte> key, byte[] plaintext)
        {
            using var aes = new AesGcm(key, HybridEncryptor.TagSizeInBytes);

            aes.Decrypt(
                nonce,
                ciphertext.AsSpan(0, plaintext.Length),
                ciphertext.AsSpan(plaintext.Length, HybridEncryptor.TagSizeInBytes),
                plaintext);
        }
    }
}
