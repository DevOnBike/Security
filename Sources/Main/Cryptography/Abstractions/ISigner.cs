namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    public interface ISigner
    {
        /// <summary>
        /// Signs <paramref name="data"/> with the given private key
        /// (DER-encoded PKCS#8 PrivateKeyInfo, as held in <c>IAsymmetricPrivateKey.Content</c>).
        /// </summary>
        byte[] CreateSignature(byte[] data, byte[] privateKey);

        /// <summary>
        /// Signs <paramref name="data"/> with the private key of the given key pair.
        /// </summary>
        byte[] CreateSignature(byte[] data, IAsymmetricKeyPair keyPair);

        /// <summary>
        /// Verifies <paramref name="signature"/> over <paramref name="data"/> using the given public key
        /// (DER-encoded SubjectPublicKeyInfo, as held in <c>IAsymmetricPublicKey.Content</c>).
        /// </summary>
        bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey);

        /// <summary>
        /// Verifies <paramref name="signature"/> over <paramref name="data"/> using the public key of the given key pair.
        /// </summary>
        bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair);
    }
}
