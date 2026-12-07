using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Streaming AES-256-GCM using the built-in <see cref="AesGcm"/> class.
    /// Wire format documented on <see cref="AbstractStreamingAesGcm"/>;
    /// byte-compatible with <c>BouncyCastleStreamingAesGcm</c>.
    /// </summary>
    public class MicrosoftStreamingAesGcm : AbstractStreamingAesGcm
    {
        public MicrosoftStreamingAesGcm(IKeyDerivationFunction kdf) : base(kdf)
        {
        }

        public MicrosoftStreamingAesGcm() : this(new MicrosoftHkdfKeyDerivationFunction())
        {
        }

        /// <inheritdoc />
        protected override void SealChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output)
        {
            using var aes = new AesGcm(key, TagSizeInBytes);

            aes.Encrypt(nonce, plaintext, output[..plaintext.Length], output[plaintext.Length..]);
        }

        /// <inheritdoc />
        protected override void OpenChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> sealedChunk, Span<byte> plaintext)
        {
            using var aes = new AesGcm(key, TagSizeInBytes);

            aes.Decrypt(nonce, sealedChunk[..plaintext.Length], sealedChunk[plaintext.Length..], plaintext);
        }
    }
}
