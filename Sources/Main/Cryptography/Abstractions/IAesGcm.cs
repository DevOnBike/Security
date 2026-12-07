using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// AES-256-GCM (NIST SP 800-38D) authenticated encryption.
    /// The payload layout is nonce + tag + ciphertext, matching the ChaCha20-Poly1305 contracts.
    /// </summary>
    public interface IAesGcm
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
