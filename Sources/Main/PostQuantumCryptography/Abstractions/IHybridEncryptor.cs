using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Defines the contract for a hybrid encryption service: the data is encrypted under a key derived from both a
    /// classical key agreement and a post-quantum key encapsulation, to a recipient who has a key pair of each kind.
    /// <para>
    /// <see cref="HybridEncryptor"/> is the implementation and describes the construction (ephemeral-static EC or
    /// X25519 agreement, a KEM, NIST SP 800-56C Rev. 2 combination, AES-256-GCM). Only public keys go in, so the
    /// sender is not authenticated: anybody who has the recipient's public keys can make a ciphertext.
    /// </para>
    /// <para>
    /// Format change: since 11.2.0 the key is bound to both encapsulations of the ciphertext. Ciphertexts made by
    /// 11.2.0 and later cannot be read by earlier versions of the library.
    /// </para>
    /// </summary>
    public interface IHybridEncryptor
    {
        /// <summary>
        /// Encrypts plaintext data using a hybrid scheme involving a classical and a PQC public key. Every call
        /// generates a new ephemeral key, a new encapsulation and a new nonce.
        /// </summary>
        /// <param name="plaintext">The data to encrypt.</param>
        /// <param name="classicalPublicKey">
        /// The recipient's classical public key: EC or X25519, DER SubjectPublicKeyInfo. <see cref="HybridEncryptor"/>
        /// raises <see cref="UnsupportedAlgorithmException"/> for a key of another type.
        /// </param>
        /// <param name="pqcPublicKey">The recipient's post-quantum public key (e.g., ML-KEM), DER SubjectPublicKeyInfo.</param>
        /// <returns>An object containing the complete hybrid ciphertext.</returns>
        IHybridCiphertext Encrypt(
            byte[] plaintext, 
            IAsymmetricPublicKey classicalPublicKey,
            IAsymmetricPublicKey pqcPublicKey);
    }
}

