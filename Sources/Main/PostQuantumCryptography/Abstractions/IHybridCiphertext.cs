namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Holds the result of a hybrid encryption operation: what <see cref="IHybridEncryptor"/> returns and
    /// <see cref="IHybridDecryptor"/> takes. All four fields are needed to decrypt and none of them is secret;
    /// how they are serialised and stored is left to the caller. The field descriptions below are those of
    /// <see cref="HybridEncryptor"/>.
    /// <para>
    /// Since 11.2.0 the encryption key depends on both encapsulations, byte for byte, as well as on the two shared
    /// secrets. Keep the fields exactly as they were produced: a ciphertext whose encapsulation was re-encoded or
    /// otherwise altered no longer decrypts.
    /// </para>
    /// <para>
    /// The format has no associated data and does not say who the sender was.
    /// </para>
    /// </summary>
    public interface IHybridCiphertext
    {
        /// <summary>
        /// Gets the key encapsulation data for the classical algorithm: the sender's ephemeral public key (EC or
        /// X25519) as DER SubjectPublicKeyInfo, generated for this one message.
        /// </summary>
        byte[] ClassicalEncapsulation { get; }

        /// <summary>
        /// Gets the key encapsulation data for the post-quantum algorithm (the ML-KEM ciphertext, with the default KEM).
        /// </summary>
        byte[] PqcEncapsulation { get; }

        /// <summary>
        /// Gets the ciphertext of the actual data, encrypted with a key derived from the combined secrets:
        /// AES-256-GCM, with the 16-byte authentication tag appended at the end.
        /// </summary>
        byte[] Ciphertext { get; }

        /// <summary>
        /// Gets the nonce used for the symmetric encryption (12 bytes).
        /// </summary>
        byte[] Nonce { get; }
    }
}

