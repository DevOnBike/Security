namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Defines a factory for generating asymmetric key pairs.
    /// This abstracts the initialization and generation process.
    /// </summary>
    public interface IAsymmetricKeyPairGenerator
    {
        /// <summary>
        /// Generates a new asymmetric key pair. The private key of the pair is secret material: dispose it
        /// (<see cref="IDisposable.Dispose"/> of <see cref="IAsymmetricKeyPair.Private"/>) when it is no longer needed.
        /// </summary>
        /// <returns>An object implementing IAsymmetricKeyPair.</returns>
        IAsymmetricKeyPair GenerateKeyPair();
    }
}
