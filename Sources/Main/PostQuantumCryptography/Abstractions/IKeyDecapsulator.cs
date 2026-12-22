using DevOnBike.Heimdall.Cryptography.Abstractions;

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
    }
}