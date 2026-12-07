using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// AES-256-GCM-SIV (RFC 8452): nonce-misuse-resistant authenticated encryption.
    /// Unlike plain GCM, repeating a nonce with the same key only reveals whether two
    /// plaintexts were identical — it does not break confidentiality or authenticity.
    /// Use it where nonce uniqueness cannot be guaranteed (stateless services,
    /// key-value caches, high-volume random nonces).
    /// The payload layout is nonce + tag + ciphertext, matching the other AEAD contracts.
    /// </summary>
    public interface IAesGcmSiv
    {
        /// <summary>
        /// Encrypts the plaintext. Returns nonce + tag + ciphertext.
        /// </summary>
        byte[] Encrypt(ISecret key, byte[] toEncrypt);

        /// <summary>
        /// Decrypts a nonce + tag + ciphertext payload. Throws when authentication fails.
        /// </summary>
        byte[] Decrypt(ISecret key, byte[] toDecrypt);
    }
}
