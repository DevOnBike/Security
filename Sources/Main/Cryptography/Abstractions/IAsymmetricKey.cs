namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Represents a generic asymmetric key: an algorithm name and the encoded key.
    /// </summary>
    public interface IAsymmetricKey
    {
        /// <summary>
        /// Gets the algorithm name associated with the key (e.g., "ML-KEM-768", "Ed25519", "HSS/LMS").
        /// It is a label: no class of the library reads it or compares it with <see cref="Content"/>.
        /// </summary>
        string AlgorithmName { get; }

        /// <summary>
        /// Gets the encoded key. The key generators of the library produce DER: SubjectPublicKeyInfo for a public key
        /// and PKCS#8 PrivateKeyInfo for a private key. HSS/LMS keys are not DER: the public key is the RFC 8554
        /// encoding and the private key is Bouncy Castle's encoding of the HSS key state.
        /// </summary>
        /// <remarks>
        /// For a private key this is secret material. The key classes of the library return the array they hold, not a
        /// copy, and <see cref="Contracts.AsymmetricPrivateKey.Dispose"/> overwrites that array with zeros.
        /// </remarks>
        /// <returns>A byte array containing the encoded key.</returns>
        byte[] Content { get; }
    }
}

