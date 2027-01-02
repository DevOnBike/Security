using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439) using the built-in <see cref="ChaCha20Poly1305"/> class.
    /// <para>
    /// SECURITY NOTE: the 96-bit nonce is generated randomly per message. With random
    /// nonces a single key must not protect more than ~2^32 messages, or the risk of a
    /// nonce collision (which is catastrophic for Poly1305) becomes non-negligible.
    /// For high-volume or long-lived keys use <see cref="MicrosoftXChaCha20Poly1305"/>
    /// (192-bit nonce), which is designed for safe random nonce generation.
    /// </para>
    /// </summary>
    public class MicrosoftChaCha20Poly1305 : AbstractChaCha20Poly1305, IChaCha20Poly1305
    {
        private readonly IRandom _random;

        public MicrosoftChaCha20Poly1305(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc/>
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var output = new byte[GetEncryptionTotalLength(toEncrypt)];
            var nonce = CreateNonceBuffer();
            var tag = CreateTagBuffer();
            var encrypted = new byte[toEncrypt.Length];

            // key material lives only in a pinned, zeroed-on-dispose buffer
            using var safeKey = SafeByteArray.Create(ChaCha20Constants.KeySizeInBytes);

            key.Fill(safeKey);

            _random.Fill(nonce);

            using var chacha = new ChaCha20Poly1305(safeKey);

            chacha.Encrypt(nonce, toEncrypt, encrypted, tag);

            FillNonce(output, nonce);
            FillTag(output, tag);
            FillData(output, encrypted);

            return output; // nonce + tag + encrypted
        }

        /// <inheritdoc/>
        public byte[] Decrypt(ISecret key, byte[] toDecrypt)
        {
            if (toDecrypt.Length < ChaCha20Constants.NonceSizeInBytes + ChaCha20Constants.TagSizeInBytes)
            {
                throw new ArgumentException("Ciphertext too short.", nameof(toDecrypt));
            }

            var nonce = CreateNonceBuffer();
            var tag = CreateTagBuffer();
            var output = new byte[GetDataLength(toDecrypt)];

            using var safeKey = SafeByteArray.Create(ChaCha20Constants.KeySizeInBytes);

            key.Fill(safeKey);

            ExtractNonce(toDecrypt, nonce);
            ExtractTag(toDecrypt, tag);

            var encrypted = new byte[output.Length];

            ExtractData(toDecrypt, encrypted);

            using var chacha = new ChaCha20Poly1305(safeKey);

            chacha.Decrypt(nonce, encrypted, tag, output);

            return output; // decrypted data only
        }
    }
}