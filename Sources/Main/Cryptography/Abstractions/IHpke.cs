namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// HPKE (RFC 9180) single-shot public-key authenticated encryption in base mode.
    /// Keys are the suite's raw encapsulation (public) and decapsulation (private) keys;
    /// the concrete suite (KEM / KDF / AEAD) is fixed by the implementation instance,
    /// and both sides must use the same suite.
    /// <para>
    /// The associated data is authenticated but not encrypted, and it is not part of the output: the receiver must
    /// pass the same bytes to <see cref="Open"/>. The same holds for <c>info</c>, which names the context of the
    /// message. For both, <c>null</c> means empty. The sender is not authenticated in base mode.
    /// </para>
    /// <para>
    /// The one implementation, <c>MicrosoftHpke</c>, exists only in the net11.0 build of the library and is
    /// experimental (diagnostic <c>SYSLIB5009</c>); check <c>Hpke.IsSupported</c> for the suite before use.
    /// </para>
    /// </summary>
    public interface IHpke
    {
        /// <summary>
        /// Generates a recipient key pair for the implementation's suite.
        /// </summary>
        (byte[] EncapsulationKey, byte[] DecapsulationKey) GenerateKeyPair();

        /// <summary>
        /// Seals the plaintext to the recipient's encapsulation (public) key.
        /// </summary>
        (byte[] EncapsulatedSecret, byte[] Ciphertext) Seal(
            byte[] recipientEncapsulationKey,
            byte[] plaintext,
            byte[]? associatedData = null,
            byte[]? info = null);

        /// <summary>
        /// Opens a sealed message with the recipient's decapsulation (private) key.
        /// Throws a <see cref="System.Security.Cryptography.CryptographicException"/> when authentication fails.
        /// </summary>
        byte[] Open(
            byte[] recipientDecapsulationKey,
            byte[] encapsulatedSecret,
            byte[] ciphertext,
            byte[]? associatedData = null,
            byte[]? info = null);
    }
}
