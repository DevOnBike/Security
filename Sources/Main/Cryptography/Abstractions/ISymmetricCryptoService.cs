namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Contract for a symmetric encryption service that holds its own key.
    /// The library has no implementation of it and no class of the library uses it; the AEAD contracts
    /// (<see cref="IXChaCha20Poly1305"/>, <see cref="IAesGcm"/> and the others in this namespace) are what the library offers.
    /// </summary>
    public interface ISymmetricCryptoService
    {
        /// <summary>Key size, in bits, that the implementation recommends.</summary>
        int RecommendedKeySizeBits { get; }

        byte[] Encrypt(byte[] data);
        byte[] Decrypt(byte[] encrypted);
    }

}