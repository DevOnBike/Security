using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Authenticated encryption over streams of arbitrary length, processed in
    /// chunks with constant memory. Each chunk is individually authenticated and
    /// bound to its position, so truncation, reordering and chunk removal are
    /// detected — unlike naive CryptoStream-style encryption.
    /// <para>
    /// The implementations, <see cref="MicrosoftStreamingAesGcm"/> and <see cref="BouncyCastleStreamingAesGcm"/>, are
    /// byte-compatible; <see cref="AbstractStreamingAesGcm"/> documents the wire format, the key and the exceptions.
    /// Like the other AEAD contracts this one takes no associated data. Neither method closes or flushes a stream.
    /// </para>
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
        /// <para>
        /// Plaintext reaches <paramref name="output"/> chunk by chunk, as each chunk is verified, and a stream that was
        /// cut short is only recognised at its end. When this method throws, discard everything it wrote: until it
        /// returns, the output is not known to be the complete message.
        /// </para>
        /// </summary>
        void Decrypt(ISecret key, Stream input, Stream output);
    }
}
