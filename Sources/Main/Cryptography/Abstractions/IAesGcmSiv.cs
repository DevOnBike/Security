using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// AES-256-GCM-SIV (RFC 8452): nonce-misuse-resistant authenticated encryption.
    /// Unlike plain GCM, repeating a nonce with the same key only reveals whether two
    /// plaintexts were identical — it does not break confidentiality or authenticity.
    /// Use it where nonce uniqueness cannot be guaranteed (stateless services,
    /// key-value caches, high-volume random nonces).
    /// The payload layout is nonce (12 bytes) + tag (16 bytes) + ciphertext, matching the other AEAD contracts; the key
    /// is 32 bytes. The library has one implementation, <see cref="BouncyCastleAesGcmSiv"/>, which still uses a fresh
    /// random nonce for every message.
    /// <para>
    /// The contract takes no associated data, so a ciphertext is not bound to the place it is used in: under one key,
    /// a ciphertext made for one purpose (a field, a record type, a tenant) also decrypts when it is presented for
    /// another. Use a separate key for each purpose, for example one derived with <see cref="IKeyDerivationFunction"/>.
    /// </para>
    /// </summary>
    public interface IAesGcmSiv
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
