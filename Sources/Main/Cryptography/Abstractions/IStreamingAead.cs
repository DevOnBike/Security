using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Authenticated encryption over streams of arbitrary length, processed in
    /// chunks with constant memory. Each chunk is individually authenticated and
    /// bound to its position, so truncation, reordering and chunk removal are
    /// detected — unlike naive CryptoStream-style encryption.
    /// </summary>
    public interface IStreamingAead
    {
        /// <summary>
        /// Encrypts <paramref name="input"/> from its current position to the end,
        /// writing the framed ciphertext to <paramref name="output"/>.
        /// </summary>
        void Encrypt(ISecret key, Stream input, Stream output);

        /// <summary>
        /// Decrypts a stream produced by <see cref="Encrypt"/>, writing the plaintext
        /// to <paramref name="output"/>. Throws on any tampering, truncation or reordering.
        /// </summary>
        void Decrypt(ISecret key, Stream input, Stream output);
    }
}
