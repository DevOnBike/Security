using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Ascon-AEAD128 (NIST SP 800-232), the NIST lightweight-cryptography AEAD
    /// for constrained environments. 128-bit key, 128-bit nonce, 128-bit tag.
    /// The payload layout is nonce + tag + ciphertext, matching the other AEAD contracts.
    /// </summary>
    public interface IAsconAead128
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
