using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using Microsoft.AspNetCore.DataProtection;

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
        /// <c>null</c>, and <see cref="UnsupportedAlgorithmException"/> for a classical private key that is neither EC nor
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

        /// <summary>
        /// Decrypts a hybrid ciphertext with private keys that are held as secrets, for example two
        /// <see cref="Primitives.SealedSecret"/>. The bytes of each secret are the same as for the other overload:
        /// DER-encoded PKCS#8 PrivateKeyInfo.
        /// <para>
        /// The keys are open during this call only, in buffers that never move and that are wiped at the end, also after a
        /// failure. <see cref="HybridDecryptor"/> opens each key for its own step, one after the other, and opens none for a
        /// ciphertext whose payload is missing. The copies that the algorithms make in objects of their own are not wiped
        /// by this method.
        /// </para>
        /// <para>
        /// An implementation of this interface that has only the other overload gets this method from the interface: both
        /// keys are then open until it returns, and their <see cref="IAsymmetricKey.AlgorithmName"/> is empty. The
        /// exceptions are those of the other overload, and a secret can also refuse to open; for a sealed secret these are
        /// the last three exceptions below.
        /// </para>
        /// </summary>
        /// <param name="hybridCiphertext">The hybrid ciphertext object.</param>
        /// <param name="classicalPrivateKey">The recipient's classical private key as a secret: EC or X25519.</param>
        /// <param name="pqcPrivateKey">The recipient's post-quantum private key as a secret.</param>
        /// <returns>The original plaintext data.</returns>
        /// <exception cref="ArgumentNullException">An argument is <c>null</c>.</exception>
        /// <exception cref="ObjectDisposedException">A secret, or the vault of a sealed secret, is disposed.</exception>
        /// <exception cref="DamagedSecretException">A sealed secret, or the master key of its vault, is damaged.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The cases of the other overload.</exception>
        /// <exception cref="SecretProtectionException">The system refused to open the master key of the vault.</exception>
        byte[] Decrypt(
            IHybridCiphertext hybridCiphertext,
            ISecret classicalPrivateKey,
            ISecret pqcPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(hybridCiphertext);
            ArgumentNullException.ThrowIfNull(classicalPrivateKey);
            ArgumentNullException.ThrowIfNull(pqcPrivateKey);

            using var classical = PrivateKeyFromSecret.Open(classicalPrivateKey);
            using var pqc = PrivateKeyFromSecret.Open(pqcPrivateKey);

            return Decrypt(hybridCiphertext, classical, pqc);
        }
    }
}

