using System.Buffers.Binary;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Shared framing for streaming AES-256-GCM (a STREAM-style construction, as used
    /// by Tink streaming AEAD and age):
    /// <code>
    /// payload = salt(16) || noncePrefix(7) || chunk_0 || chunk_1 || ...
    /// chunk_i = AES-256-GCM(subkey, nonce_i, plaintextChunk_i)   // ciphertext || tag
    /// nonce_i = noncePrefix(7) || counter_be32(4) || lastChunkFlag(1)
    /// subkey  = HKDF-SHA256(ikm = key, salt = salt, info = "DevOnBike.Heimdall.StreamingAesGcm.v1")
    /// </code>
    /// The counter in the nonce pins every chunk to its position and the final-chunk
    /// flag authenticates the end of the stream, so chunks cannot be reordered,
    /// removed, duplicated, or the stream truncated, without failing authentication.
    /// Memory use is constant (one chunk buffer), independent of stream length.
    /// <para>
    /// The key given to <see cref="Encrypt"/> and <see cref="Decrypt"/> is input to HKDF, not the AES key; a fresh salt
    /// gives every stream its own AES key. The key must hold at least <see cref="MinKeySizeInBytes"/> (32) bytes of
    /// key material: HKDF does not add strength, so a shorter key would make an "AES-256" stream that is only as strong
    /// as that key, and an empty key one that everybody can read. Since 11.3.0 a shorter key is refused with
    /// <see cref="ArgumentException"/> before anything is read or written. Salt and nonce prefix come from the operating
    /// system's random number generator.
    /// </para>
    /// <para>
    /// <see cref="Decrypt"/> raises <see cref="CryptographicException"/> for a chunk that does not authenticate (altered
    /// data, another key, chunks moved or removed) and for a stream that ends before its final chunk, and
    /// <see cref="EndOfStreamException"/> for input that ends inside the 23-byte header. One stream holds at most
    /// 2^32 chunks; beyond that <see cref="Encrypt"/> raises <see cref="OverflowException"/>.
    /// </para>
    /// </summary>
    public abstract class AbstractStreamingAesGcm : IStreamingAead
    {
        /// <summary>Plaintext bytes per chunk; only the last chunk of a stream may be shorter (or empty).</summary>
        public const int ChunkSizeInBytes = 64 * 1024;
        /// <summary>Length of the random HKDF salt at the start of a stream.</summary>
        public const int SaltSizeInBytes = 16;
        /// <summary>Length of the random nonce prefix that follows the salt.</summary>
        public const int NoncePrefixSizeInBytes = 7;
        /// <summary>Length of the AES-GCM nonce of a chunk: prefix, 32-bit chunk counter, last-chunk flag.</summary>
        public const int NonceSizeInBytes = 12;
        /// <summary>Length of the authentication tag appended to every chunk.</summary>
        public const int TagSizeInBytes = 16;
        /// <summary>Length of the derived AES-256 key of a stream. It is not the length of the caller's key.</summary>
        public const int KeySizeInBytes = 32;
        /// <summary>Smallest accepted length of the caller's key (the HKDF input): 256 bits, the strength of the derived key.</summary>
        public const int MinKeySizeInBytes = 32;

        private static readonly byte[] KdfInfo = "DevOnBike.Heimdall.StreamingAesGcm.v1"u8.ToArray();

        private readonly IKeyDerivationFunction _kdf;

        /// <param name="kdf">
        /// Derives the AES key of a stream; it is called with the salt as <c>label</c> and the fixed info as <c>context</c>.
        /// The format above needs HKDF-SHA256 here. A stream written with another function can only be read with that function.
        /// </param>
        protected AbstractStreamingAesGcm(IKeyDerivationFunction kdf)
        {
            _kdf = kdf;
        }

        /// <inheritdoc />
        public void Encrypt(ISecret key, Stream input, Stream output)
        {
            ValidateKey(key);

            Span<byte> header = stackalloc byte[SaltSizeInBytes + NoncePrefixSizeInBytes];

            RandomNumberGenerator.Fill(header);

            output.Write(header);

            using var subKey = DeriveSubKey(key, header[..SaltSizeInBytes]);

            var noncePrefix = header.Slice(SaltSizeInBytes, NoncePrefixSizeInBytes);
            var plain = new byte[ChunkSizeInBytes + 1]; // +1 lookahead byte to detect the last chunk
            var sealedChunk = new byte[ChunkSizeInBytes + TagSizeInBytes];
            Span<byte> nonce = stackalloc byte[NonceSizeInBytes];

            noncePrefix.CopyTo(nonce);

            var buffered = input.ReadAtLeast(plain, plain.Length, throwOnEndOfStream: false);
            var counter = 0u;

            while (true)
            {
                var last = buffered <= ChunkSizeInBytes;
                var length = last ? buffered : ChunkSizeInBytes;

                FillNonce(nonce, counter, last);
                SealChunk(subKey, nonce, plain.AsSpan(0, length), sealedChunk.AsSpan(0, length + TagSizeInBytes));

                output.Write(sealedChunk, 0, length + TagSizeInBytes);

                if (last)
                {
                    return;
                }

                checked { counter++; }

                plain[0] = plain[ChunkSizeInBytes]; // carry the lookahead byte over
                buffered = 1 + input.ReadAtLeast(plain.AsSpan(1), ChunkSizeInBytes, throwOnEndOfStream: false);
            }
        }

        /// <inheritdoc />
        public void Decrypt(ISecret key, Stream input, Stream output)
        {
            ValidateKey(key);

            Span<byte> header = stackalloc byte[SaltSizeInBytes + NoncePrefixSizeInBytes];

            input.ReadExactly(header);

            using var subKey = DeriveSubKey(key, header[..SaltSizeInBytes]);

            var noncePrefix = header.Slice(SaltSizeInBytes, NoncePrefixSizeInBytes);
            var sealedChunk = new byte[ChunkSizeInBytes + TagSizeInBytes + 1]; // +1 lookahead byte
            var plain = new byte[ChunkSizeInBytes];
            Span<byte> nonce = stackalloc byte[NonceSizeInBytes];

            noncePrefix.CopyTo(nonce);

            var buffered = input.ReadAtLeast(sealedChunk, sealedChunk.Length, throwOnEndOfStream: false);
            var counter = 0u;

            while (true)
            {
                var last = buffered <= ChunkSizeInBytes + TagSizeInBytes;
                var length = last ? buffered : ChunkSizeInBytes + TagSizeInBytes;

                if (length < TagSizeInBytes)
                {
                    throw new CryptographicException("Truncated stream: incomplete final chunk.");
                }

                FillNonce(nonce, counter, last);
                OpenChunk(subKey, nonce, sealedChunk.AsSpan(0, length), plain.AsSpan(0, length - TagSizeInBytes));

                output.Write(plain, 0, length - TagSizeInBytes);

                if (last)
                {
                    return;
                }

                checked { counter++; }

                sealedChunk[0] = sealedChunk[ChunkSizeInBytes + TagSizeInBytes]; // carry the lookahead byte over
                buffered = 1 + input.ReadAtLeast(sealedChunk.AsSpan(1), ChunkSizeInBytes + TagSizeInBytes, throwOnEndOfStream: false);
            }
        }

        /// <summary>
        /// AEAD-seals one chunk: writes ciphertext || tag into <paramref name="output"/>
        /// (sized plaintext length + 16).
        /// </summary>
        protected abstract void SealChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output);

        /// <summary>
        /// Opens one ciphertext || tag chunk into <paramref name="plaintext"/>
        /// (sized input length - 16). Must throw <see cref="CryptographicException"/>
        /// when authentication fails.
        /// </summary>
        protected abstract void OpenChunk(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> sealedChunk, Span<byte> plaintext);

        private static void ValidateKey(ISecret key)
        {
            ArgumentNullException.ThrowIfNull(key);

            if (key.Length < MinKeySizeInBytes)
            {
                // the length is not secret, and it is the caller's own key: say what is wrong
                throw new ArgumentException(
                    FormattableString.Invariant($"The key must hold at least {MinKeySizeInBytes} bytes; this one holds {key.Length}."),
                    nameof(key));
            }
        }

        private SafeByteArray DeriveSubKey(ISecret key, ReadOnlySpan<byte> salt)
        {
            using var ikm = SafeByteArray.Create(key.Length);

            key.Fill(ikm);

            // derived into a buffer that cannot move, so the wipe of the caller's using removes the only copy
            var subKey = SafeByteArray.Create(KeySizeInBytes);

            try
            {
                _kdf.DeriveKey(ikm, subKey.Span, salt, KdfInfo);
            }
            catch
            {
                subKey.Dispose();

                throw;
            }

            return subKey;
        }

        private static void FillNonce(Span<byte> nonce, uint counter, bool lastChunk)
        {
            BinaryPrimitives.WriteUInt32BigEndian(nonce.Slice(NoncePrefixSizeInBytes, sizeof(uint)), counter);

            nonce[NonceSizeInBytes - 1] = lastChunk ? (byte)1 : (byte)0;
        }
    }
}
