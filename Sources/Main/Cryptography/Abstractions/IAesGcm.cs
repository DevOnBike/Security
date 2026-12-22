using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// AES-256-GCM (NIST SP 800-38D) authenticated encryption with a 32-byte key and a fresh 96-bit nonce per message.
    /// The payload layout is nonce (12 bytes) + tag (16 bytes) + ciphertext, matching the ChaCha20-Poly1305 contracts.
    /// <see cref="MicrosoftAesGcm"/> and <see cref="BouncyCastleAesGcm"/> are byte-compatible: each reads what the other wrote.
    /// <para>
    /// With random 96-bit nonces do not encrypt more than about 2^32 messages under one key;
    /// <see cref="IAesGcmSiv"/> or <see cref="IXChaCha20Poly1305"/> are the choices for higher volumes.
    /// </para>
    /// <para>
    /// The contract takes no associated data, so a ciphertext is not bound to the place it is used in: under one key,
    /// a ciphertext made for one purpose (a field, a record type, a tenant) also decrypts when it is presented for
    /// another. Use a separate key for each purpose, for example one derived with <see cref="IKeyDerivationFunction"/>.
    /// </para>
    /// </summary>
    public interface IAesGcm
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
