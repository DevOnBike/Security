using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using static DevOnBike.Heimdall.Cryptography.AesGcmConstants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// AES-256-GCM (NIST SP 800-38D) using the built-in <see cref="AesGcm"/> class.
    /// Payload layout: nonce + tag + ciphertext.
    /// <para>
    /// SECURITY NOTE: the 96-bit nonce is generated randomly per message. With random
    /// nonces a single key must not protect more than ~2^32 messages (SP 800-38D limits
    /// random-IV usage), or the risk of a nonce collision becomes non-negligible.
    /// For high-volume or long-lived keys use <see cref="MicrosoftXChaCha20Poly1305"/>.
    /// </para>
    /// </summary>
    public class MicrosoftAesGcm : IAesGcm
    {
        private readonly IRandom _random;

        public MicrosoftAesGcm(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc />
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var output = new byte[NonceSizeInBytes + TagSizeInBytes + toEncrypt.Length];

            Span<byte> outputSpan = output;

            var nonce = outputSpan.Slice(0, NonceSizeInBytes);
            var tag = outputSpan.Slice(NonceSizeInBytes, TagSizeInBytes);
            var cipher = outputSpan.Slice(NonceSizeInBytes + TagSizeInBytes);

            _random.Fill(nonce);

            using var safeKey = SafeByteArray.Create(KeySizeInBytes); // pinned: wipe on dispose is reliable

            key.Fill(safeKey);

            using var aes = new AesGcm(safeKey.ReadOnlySpan, TagSizeInBytes);

            aes.Encrypt(nonce, toEncrypt, cipher, tag);

            return output; // nonce + tag + encrypted
        }

        /// <inheritdoc />
        public byte[] Decrypt(ISecret key, byte[] toDecrypt)
        {
            if (toDecrypt.Length < NonceSizeInBytes + TagSizeInBytes)
            {
                throw new ArgumentException("Ciphertext too short.", nameof(toDecrypt));
            }

            ReadOnlySpan<byte> inputSpan = toDecrypt;

            var nonce = inputSpan.Slice(0, NonceSizeInBytes);
            var tag = inputSpan.Slice(NonceSizeInBytes, TagSizeInBytes);
            var cipher = inputSpan.Slice(NonceSizeInBytes + TagSizeInBytes);

            var output = new byte[cipher.Length];

            using var safeKey = SafeByteArray.Create(KeySizeInBytes); // pinned: wipe on dispose is reliable

            key.Fill(safeKey);

            using var aes = new AesGcm(safeKey.ReadOnlySpan, TagSizeInBytes);

            aes.Decrypt(nonce, cipher, tag, output);

            return output; // decrypted data only
        }
    }
}
