using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439) authenticated encryption with a 32-byte key and a random 96-bit nonce.
    /// The payload layout is nonce (12 bytes) + tag (16 bytes) + ciphertext.
    /// <see cref="MicrosoftChaCha20Poly1305"/> and <see cref="BouncyCastleChaCha20Poly1305"/> are byte-compatible:
    /// each reads what the other wrote.
    /// <para>
    /// With random 96-bit nonces do not encrypt more than about 2^32 messages under one key;
    /// <see cref="IXChaCha20Poly1305"/> (192-bit nonce) is the choice for higher volumes.
    /// </para>
    /// <para>
    /// The contract takes no associated data, so a ciphertext is not bound to the place it is used in: under one key,
    /// a ciphertext made for one purpose (a field, a record type, a tenant) also decrypts when it is presented for
    /// another. Use a separate key for each purpose, for example one derived with <see cref="IKeyDerivationFunction"/>.
    /// </para>
    /// </summary>
    public interface IChaCha20Poly1305
    {
        /// <summary>
        /// Encrypts the plaintext. Returns nonce + tag + ciphertext.
        /// </summary>
        byte[] Encrypt(ISecret key, byte[] toEncrypt);

        /// <summary>
        /// Decrypts a nonce + tag + ciphertext payload. Throws <see cref="ArgumentException"/> when the payload is shorter
        /// than a nonce and a tag, and throws when authentication fails (the exception type depends on the implementation:
        /// a <see cref="System.Security.Cryptography.CryptographicException"/> from the .NET class,
        /// <see cref="Org.BouncyCastle.Crypto.InvalidCipherTextException"/> from the Bouncy Castle class).
        /// </summary>
        byte[] Decrypt(ISecret key, byte[] toDecrypt);
    }
}

