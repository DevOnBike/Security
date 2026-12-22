using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Ascon-AEAD128 (NIST SP 800-232), the NIST lightweight-cryptography AEAD
    /// for constrained environments. 128-bit key, 128-bit nonce, 128-bit tag.
    /// The payload layout is nonce (16 bytes) + tag (16 bytes) + ciphertext, matching the other AEAD contracts.
    /// The library has one implementation, <see cref="BouncyCastleAsconAead128"/>.
    /// <para>
    /// The contract takes no associated data, so a ciphertext is not bound to the place it is used in: under one key,
    /// a ciphertext made for one purpose (a field, a record type, a tenant) also decrypts when it is presented for
    /// another. Use a separate key for each purpose, for example one derived with <see cref="IKeyDerivationFunction"/>.
    /// </para>
    /// </summary>
    public interface IAsconAead128
    {
        /// <summary>
        /// Encrypts the plaintext. Returns nonce + tag + ciphertext.
        /// </summary>
        byte[] Encrypt(ISecret key, byte[] toEncrypt);

        /// <summary>
        /// Decrypts a nonce + tag + ciphertext payload. Throws <see cref="ArgumentException"/> when the payload is shorter
        /// than a nonce and a tag, and a <see cref="System.Security.Cryptography.CryptographicException"/> when
        /// authentication fails (altered payload, other key).
        /// </summary>
        byte[] Decrypt(ISecret key, byte[] toDecrypt);
    }
}
