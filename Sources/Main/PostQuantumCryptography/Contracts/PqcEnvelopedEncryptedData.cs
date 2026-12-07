namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    public sealed class PqcEnvelopedEncryptedData
    {
        /// <summary>
        /// The encapsulation blob from the Post-Quantum Cryptography (PQC) algorithm.
        /// This is used to regenerate the Key Encryption Key (KEK) during decryption.
        /// </summary>
        public byte[] Encapsulation { get; init; }

        /// <summary>
        /// The classical (ECDH) encapsulation: the ephemeral public key
        /// (DER-encoded SubjectPublicKeyInfo) generated for this message.
        /// Together with the recipient's static private key it recreates the
        /// classical half of the hybrid secret (ephemeral-static ECDH,
        /// NIST SP 800-56A).
        /// </summary>
        public byte[] ClassicalEncapsulation { get; init; }

        /// <summary>
        /// The Data Encryption Key (DEK), which was used to encrypt the actual data, wrapped by the KEK.
        /// This is a critical component of envelope encryption.
        /// </summary>
        public byte[] WrappedDek { get; init; }

        /// <summary>
        /// The nonce (or Initialization Vector) used for the AES-GCM encryption of the DEK.
        /// </summary>
        public byte[] KekNonce { get; init; }

        /// <summary>
        /// The authentication tag for the DEK's encryption. Used to verify its integrity.
        /// </summary>
        public byte[] KekTag { get; init; }

        /// <summary>
        /// The nonce (or Initialization Vector) used for the AES-GCM encryption of the main data.
        /// </summary>
        public byte[] DataNonce { get; init; }

        /// <summary>
        /// The authentication tag for the main data's encryption. Used to verify its integrity.
        /// </summary>
        public byte[] DataTag { get; init; }

        /// <summary>
        /// The actual encrypted payload (the ciphertext).
        /// </summary>
        public byte[] Encrypted { get; init; }
        
        /// <summary>
        /// Authenticated Associated Data.
        /// </summary>
        public byte[] Aad { get; init; }
    }

}
