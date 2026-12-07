namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// HPKE (RFC 9180) single-shot public-key authenticated encryption in base mode.
    /// Keys are the suite's raw encapsulation (public) and decapsulation (private) keys;
    /// the concrete suite (KEM / KDF / AEAD) is fixed by the implementation instance,
    /// and both sides must use the same suite.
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
            byte[] associatedData = null,
            byte[] info = null);

        /// <summary>
        /// Opens a sealed message with the recipient's decapsulation (private) key.
        /// Throws when authentication fails.
        /// </summary>
        byte[] Open(
            byte[] recipientDecapsulationKey,
            byte[] encapsulatedSecret,
            byte[] ciphertext,
            byte[] associatedData = null,
            byte[] info = null);
    }
}
