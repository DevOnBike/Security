using System.Runtime.CompilerServices;
using DevOnBike.Heimdall.Primitives;
using static DevOnBike.Heimdall.Cryptography.ChaCha20Constants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// The payload layout that the ChaCha20-Poly1305 implementations share: nonce (12 bytes) + tag (16 bytes) +
    /// ciphertext. The helpers read and write the three parts.
    /// <para>
    /// Overriding a helper that reads or writes a part changes the wire format: payloads of such a class are no longer
    /// byte-compatible with <see cref="MicrosoftChaCha20Poly1305"/> and <see cref="BouncyCastleChaCha20Poly1305"/>.
    /// </para>
    /// <para>
    /// The helpers do not check lengths. A subclass must reject a payload shorter than nonce + tag before it calls
    /// <see cref="ExtractNonce"/>, <see cref="ExtractTag"/> or <see cref="ExtractData"/>.
    /// </para>
    /// <para>
    /// The 96-bit nonce limits one key to about 2^32 messages when nonces are random; see
    /// <see cref="Abstractions.IChaCha20Poly1305"/>.
    /// </para>
    /// </summary>
    public abstract class AbstractChaCha20Poly1305
    {
        /// <summary>Returns a new 12-byte buffer for a nonce.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        protected virtual byte[] CreateNonceBuffer()
        {
            return new byte[NonceSizeInBytes];
        }

        /// <summary>Returns a new 16-byte buffer for an authentication tag.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        protected virtual byte[] CreateTagBuffer()
        {
            return new byte[TagSizeInBytes];
        }

        /// <summary>
        /// Returns a new 32-byte buffer for a key, in an array that the garbage collector never moves. Nothing wipes
        /// it: the code that takes it does. The classes of this library hold the key in
        /// <see cref="SafeByteArray.Create(int)"/> instead, which a <c>using</c> wipes.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        protected virtual byte[] CreateKeyBuffer()
        {
            return SecretBytes.Allocate(KeySizeInBytes);
        }

        /// <summary>Copies the nonce, the first 12 bytes of a payload, into <paramref name="nonce"/>.</summary>
        protected virtual void ExtractNonce(byte[] encrypted, byte[] nonce)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(encrypted, 0, nonce, 0, NonceSizeInBytes);
        }

        /// <summary>Copies the tag, the 16 bytes after the nonce of a payload, into <paramref name="tag"/>.</summary>
        protected virtual void ExtractTag(byte[] encrypted, byte[] tag)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(encrypted, NonceSizeInBytes, tag, 0, TagSizeInBytes);
        }

        /// <summary>Copies the ciphertext, all that follows nonce and tag in a payload, into <paramref name="data"/>.</summary>
        protected virtual void ExtractData(byte[] encrypted, byte[] data)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(encrypted, NonceSizeInBytes + TagSizeInBytes, data, 0, GetDataLength(encrypted));
        }

        /// <summary>Ciphertext length of a payload: its length without nonce and tag (negative if it is too short).</summary>
        protected virtual int GetDataLength(byte[] encrypted)
        {
            // nonce + tag + encrypted
            return encrypted.Length - NonceSizeInBytes - TagSizeInBytes;
        }

        /// <summary>Length of the payload for a plaintext: 28 bytes more than <paramref name="toEncrypt"/>.</summary>
        protected virtual int GetEncryptionTotalLength(byte[] toEncrypt)
        {
            // nonce + tag + encrypted
            return toEncrypt.Length + NonceSizeInBytes + TagSizeInBytes;
        }

        /// <summary>Writes the nonce at the start of the payload <paramref name="output"/>.</summary>
        protected virtual void FillNonce(byte[] output, byte[] nonce)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(nonce, 0, output, 0, NonceSizeInBytes);
        }

        /// <summary>Writes the tag after the nonce of the payload <paramref name="output"/>.</summary>
        protected virtual void FillTag(byte[] output, byte[] tag)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(tag, 0, output, NonceSizeInBytes, TagSizeInBytes);
        }

        /// <summary>Writes the tag after the nonce of the payload <paramref name="output"/>.</summary>
        protected virtual void FillTag(byte[] output, ReadOnlySpan<byte> tag)
        {
            // nonce + tag + encrypted
            var span = output.AsSpan(NonceSizeInBytes, TagSizeInBytes);

            tag.CopyTo(span);
        }

        /// <summary>Writes the ciphertext after nonce and tag of the payload <paramref name="output"/>.</summary>
        protected virtual void FillData(byte[] output, byte[] data)
        {
            // nonce + tag + encrypted
            Buffer.BlockCopy(data, 0, output, NonceSizeInBytes + TagSizeInBytes, data.Length);
        }

        /// <summary>Writes the ciphertext after nonce and tag of the payload <paramref name="output"/>.</summary>
        protected virtual void FillData(byte[] output, ReadOnlySpan<byte> data)
        {
            // nonce + tag + encrypted

            var span = output.AsSpan(NonceSizeInBytes + TagSizeInBytes);

            data.CopyTo(span);
        }
    }
}

