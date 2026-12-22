namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// A stateless digital signature scheme. Implementations: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and Ed25519
    /// (RFC 8032) with Bouncy Castle, and ML-DSA and SLH-DSA with the .NET classes (experimental, diagnostic
    /// <c>SYSLIB5006</c>; they need platform support, see <c>IsSupported</c> of the .NET class).
    /// <para>
    /// Keys are DER: PKCS#8 PrivateKeyInfo to sign, SubjectPublicKeyInfo to verify. Pass the whole message; the scheme
    /// hashes it itself.
    /// </para>
    /// <para>
    /// <c>VerifySignature</c> returns <c>false</c> for a signature that does not fit the data and the key. The Bouncy
    /// Castle classes and <c>MicrosoftMlDsaSigner</c> also return <c>false</c> for a signature that is empty, cut short
    /// or too long. A public key that cannot be read does not give <c>false</c>: it raises an exception, whose type
    /// depends on the implementation.
    /// </para>
    /// <para>
    /// HSS/LMS is not an <see cref="ISigner"/> on purpose: every signature changes its private key. See
    /// <see cref="PostQuantumCryptography.Abstractions.IStatefulSigner"/>.
    /// </para>
    /// </summary>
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
