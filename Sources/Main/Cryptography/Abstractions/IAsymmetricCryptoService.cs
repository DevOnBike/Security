namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Contract for an asymmetric encryption service that holds its own keys.
    /// The library has no implementation of it and no class of the library uses it.
    /// </summary>
    public interface IAsymmetricCryptoService
    {
        /// <summary>Key size, in bits, that the implementation recommends.</summary>
        int RecommendedKeySizeBits { get; }

        byte[] Encrypt(byte[] data);
        byte[] Decrypt(byte[] encrypted);
    }
}