using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Streaming AES-256-GCM using the Bouncy Castle cipher.
    /// Wire format documented on <see cref="AbstractStreamingAesGcm"/>;
    /// byte-compatible with <see cref="MicrosoftStreamingAesGcm"/>.
    /// </summary>
    public class BouncyCastleStreamingAesGcm : AbstractStreamingAesGcm
    {
        public BouncyCastleStreamingAesGcm(IKeyDerivationFunction kdf) : base(kdf)
        {
        }

        public BouncyCastleStreamingAesGcm() : this(new BouncyCastleHkdfKeyDerivationFunction())
        {
        }

        /// <inheritdoc />
        protected override void SealChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output)
        {
            var cipher = CreateCipher(true, key, nonce);

            var buffer = new byte[output.Length]; // ciphertext + tag
            var length = cipher.ProcessBytes(plaintext.ToArray(), 0, plaintext.Length, buffer, 0);

            cipher.DoFinal(buffer, length);

            buffer.CopyTo(output);
        }

        /// <inheritdoc />
        protected override void OpenChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> sealedChunk, Span<byte> plaintext)
        {
            var cipher = CreateCipher(false, key, nonce);

            var input = sealedChunk.ToArray();
            var buffer = new byte[plaintext.Length];
            var length = cipher.ProcessBytes(input, 0, input.Length, buffer, 0);

            try
            {
                cipher.DoFinal(buffer, length);
            }
            catch (InvalidCipherTextException e)
            {
                // the platform raises AuthenticationTagMismatchException here; CryptographicException is the base type of both
                throw InvalidCiphertextException.TagMismatch(e);
            }

            buffer.CopyTo(plaintext);
        }

        private static GcmBlockCipher CreateCipher(bool forEncryption, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
        {
            var cipher = new GcmBlockCipher(AesUtilities.CreateEngine());

            cipher.Init(forEncryption, new AeadParameters(new KeyParameter(key), TagSizeInBytes * 8, nonce.ToArray()));

            return cipher;
        }
    }
}
