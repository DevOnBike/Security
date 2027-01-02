using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Defines the contract for a hybrid decryption service, the counterpart of <see cref="IHybridEncryptor"/>.
    /// <see cref="HybridDecryptor"/> is the implementation.
    /// <para>
    /// Ciphertexts written before 11.2.0, whose key was not bound to the encapsulations, are still read, unless the
    /// decryptor is created with <c>acceptLegacyKeyDerivation: false</c>. Such a ciphertext can be changed (its
    /// ephemeral key re-encoded) and still decrypt to the same data; turn the switch off once none is left.
    /// </para>
    /// </summary>
    public interface IHybridDecryptor
    {
        /// <summary>
        /// Decrypts a hybrid ciphertext using the recipient's private keys.
        /// <para>
        /// <see cref="HybridDecryptor"/> raises a <see cref="System.Security.Cryptography.CryptographicException"/> when
        /// the payload does not authenticate (an altered ciphertext, nonce or encapsulation, or other keys than the
        /// ciphertext was made for) and when the classical encapsulation is not a usable public key of the type and
        /// curve of <paramref name="classicalPrivateKey"/>, or when the payload or the classical encapsulation is
        /// missing (<c>null</c>, as a deserializer leaves a field that the sender left out). Other faults are reported
        /// with other types, for example <see cref="ArgumentException"/> for a post-quantum encapsulation or a nonce
        /// that is missing or has the wrong length, <see cref="ArgumentNullException"/> for an argument that is
        /// <c>null</c>, and <see cref="NotSupportedException"/> for a classical private key that is neither EC nor
        /// X25519. Treat every exception as "not decrypted", and do not tell the sender which one it was.
        /// </para>
        /// </summary>
        /// <param name="hybridCiphertext">The hybrid ciphertext object.</param>
        /// <param name="classicalPrivateKey">The recipient's classical private key: EC or X25519, DER PKCS#8 PrivateKeyInfo.</param>
        /// <param name="pqcPrivateKey">The recipient's post-quantum private key (DER PKCS#8 PrivateKeyInfo).</param>
        /// <returns>The original plaintext data.</returns>
        byte[] Decrypt(
            IHybridCiphertext hybridCiphertext, 
            IAsymmetricPrivateKey classicalPrivateKey,
            IAsymmetricPrivateKey pqcPrivateKey);
    }
}

