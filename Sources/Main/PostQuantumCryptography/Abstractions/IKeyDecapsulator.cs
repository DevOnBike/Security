using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Defines the functionality for a Key Encapsulation Mechanism (KEM) receiver.
    /// </summary>
    public interface IKeyDecapsulator
    {
        /// <summary>
        /// Recovers the shared secret from the encapsulated data using the private key.
        /// </summary>
        /// <remarks>
        /// With ML-KEM an encapsulation of the wrong length raises <see cref="ArgumentException"/>, but a wrong
        /// encapsulation of the right length does not fail: it gives another, pseudo-random secret (the implicit
        /// rejection of FIPS 203). The mismatch shows only when a key derived from the secret fails to authenticate
        /// something, so a returned secret is no proof that the encapsulation was genuine.
        /// The returned array is secret material: overwrite it after use.
        /// </remarks>
        /// <param name="privateKey">Private key</param>
        /// <param name="encapsulation">The encapsulated secret received from the sender.</param>
        /// <returns>The derived shared secret.</returns>
        byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation);

        /// <summary>
        /// Recovers the shared secret with a private key that is held as a secret, for example a
        /// <see cref="Primitives.SealedSecret"/>. The bytes of the secret are those of
        /// <see cref="IAsymmetricKey.Content"/>: DER-encoded PKCS#8 PrivateKeyInfo.
        /// <code>
        /// using SealedSecret key = vault.Seal(keyPair.Private.Content);
        ///
        /// byte[] sharedSecret = kem.Decapsulate(key, encapsulation);
        /// </code>
        /// The key is open for the time of this call, in a buffer that never moves and that is wiped at the end, also after
        /// a failure. The copies that the KEM makes in objects of its own are not wiped by this method.
        /// <para>
        /// An implementation of this interface that has only the other overload gets this method from the interface. Its
        /// key object then has an empty <see cref="IAsymmetricKey.AlgorithmName"/>, and it is wiped when this method
        /// returns. Bytes that are not a private key, and an encapsulation of the wrong length, raise the exceptions of
        /// the other overload. The secret itself can also refuse to open, before the KEM runs; for a sealed secret these
        /// are the last three exceptions below. The remarks of the other overload hold for the result.
        /// </para>
        /// </summary>
        /// <param name="privateKey">The private key as a secret.</param>
        /// <param name="encapsulation">The encapsulated secret received from the sender.</param>
        /// <returns>The derived shared secret. Overwrite it after use.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="privateKey"/> or <paramref name="encapsulation"/> is <c>null</c>.</exception>
        /// <exception cref="ObjectDisposedException"><paramref name="privateKey"/>, or the vault of a sealed secret, is disposed.</exception>
        /// <exception cref="DamagedSecretException">A sealed secret, or the master key of its vault, is damaged.</exception>
        /// <exception cref="SecretProtectionException">The system refused to open the master key of the vault.</exception>
        byte[] Decapsulate(ISecret privateKey, byte[] encapsulation)
        {
            return DecapsulationWithSecret.Decapsulate(this, privateKey, encapsulation);
        }
    }
}