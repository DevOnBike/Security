using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Defines the contract for an XChaCha20-Poly1305 authenticated encryption implementation: a 32-byte key and a
    /// random 192-bit (24-byte) nonce per message. The payload layout is nonce (24 bytes) + tag (16 bytes) + ciphertext.
    /// <para>
    /// A random nonce of this size does not run into the limit of about 2^32 messages per key that the 96-bit nonce of
    /// <see cref="IChaCha20Poly1305"/> and <see cref="IAesGcm"/> has, so this is the contract for high volumes and
    /// long-lived keys. <see cref="MicrosoftXChaCha20Poly1305"/> and <see cref="BouncyCastleXChaCha20Poly1305"/> are
    /// byte-compatible: each reads what the other wrote.
    /// </para>
    /// <para>
    /// The contract takes no associated data, so a ciphertext is not bound to the place it is used in: under one key,
    /// a ciphertext made for one purpose (a field, a record type, a tenant) also decrypts when it is presented for
    /// another. Use a separate key for each purpose, for example one derived with <see cref="IKeyDerivationFunction"/>.
    /// </para>
    /// </summary>
    public interface IXChaCha20Poly1305
    {
        /// <summary>
        /// Encrypts the provided plaintext using the XChaCha20-Poly1305 algorithm.
        /// </summary>
        /// <param name="key">The secret key for encryption.</param>
        /// <param name="toEncrypt">The plaintext data to encrypt.</param>
        /// <returns>A byte array containing the nonce, authentication tag, and ciphertext.</returns>
        byte[] Encrypt(ISecret key, byte[] toEncrypt);

        /// <summary>
        /// Decrypts the provided ciphertext using the XChaCha20-Poly1305 algorithm. Throws <see cref="ArgumentException"/>
        /// when the payload is shorter than a nonce and a tag, and throws when authentication fails (the exception type
        /// depends on the implementation: a <see cref="System.Security.Cryptography.CryptographicException"/> from the
        /// .NET class, <see cref="Org.BouncyCastle.Crypto.InvalidCipherTextException"/> from the Bouncy Castle class).
        /// </summary>
        /// <param name="key">The secret key for decryption.</param>
        /// <param name="toDecrypt">A byte array containing the nonce, authentication tag, and ciphertext.</param>
        /// <returns>The original plaintext data.</returns>
        byte[] Decrypt(ISecret key, byte[] toDecrypt);
    }
}