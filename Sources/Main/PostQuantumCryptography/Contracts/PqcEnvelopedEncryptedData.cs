namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    /// <summary>
    /// An envelope of <see cref="PqcEnvelopedCryptoService"/>: the encrypted data, the wrapped data key and what the
    /// recipient needs to derive the key that unwraps it. Every field but <see cref="Aad"/> is required for
    /// decryption, and no field is secret. Serialising the fields is left to the caller.
    /// <para>
    /// Since 11.2.0 the key that wraps the data key depends on <see cref="Encapsulation"/> and
    /// <see cref="ClassicalEncapsulation"/> byte for byte, so store them exactly as they were produced. The fields
    /// themselves did not change in 11.2.0, and an envelope does not say which version wrote it.
    /// </para>
    /// </summary>
    public sealed class PqcEnvelopedEncryptedData
    {
        /// <summary>
        /// The encapsulation blob from the Post-Quantum Cryptography (PQC) algorithm.
        /// This is used to regenerate the Key Encryption Key (KEK) during decryption.
        /// With ML-KEM a blob of the right length that was altered does not fail by itself: it gives another KEK, and
        /// the envelope then fails authentication.
        /// </summary>
        public byte[] Encapsulation { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The classical (ECDH) encapsulation: the ephemeral public key
        /// (DER-encoded SubjectPublicKeyInfo) generated for this message.
        /// Together with the recipient's static private key it recreates the
        /// classical half of the hybrid secret (ephemeral-static ECDH,
        /// NIST SP 800-56A).
        /// </summary>
        public byte[] ClassicalEncapsulation { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The Data Encryption Key (DEK), which was used to encrypt the actual data, wrapped by the KEK.
        /// This is a critical component of envelope encryption.
        /// </summary>
        public byte[] WrappedDek { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The nonce (or Initialization Vector) used for the AES-GCM encryption of the DEK (12 bytes).
        /// </summary>
        public byte[] KekNonce { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The authentication tag for the DEK's encryption (16 bytes). Used to verify its integrity.
        /// </summary>
        public byte[] KekTag { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The nonce (or Initialization Vector) used for the AES-GCM encryption of the main data (12 bytes).
        /// </summary>
        public byte[] DataNonce { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The authentication tag for the main data's encryption (16 bytes). Used to verify its integrity.
        /// </summary>
        public byte[] DataTag { get; init; } = null!; // required: the type does not enforce it

        /// <summary>
        /// The actual encrypted payload (the ciphertext), as long as the data.
        /// </summary>
        public byte[] Encrypted { get; init; } = null!; // required: the type does not enforce it
        
        /// <summary>
        /// Authenticated Associated Data: the value given to <c>Encrypt</c>, or <c>null</c>. It is authenticated with
        /// the data and with the wrapped key, so an envelope whose <see cref="Aad"/> was changed does not open. It is
        /// not encrypted: it is stored here, and travels, in the clear. Do not put secrets in it.
        /// </summary>
        public byte[]? Aad { get; init; }
    }

}
