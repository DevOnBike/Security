using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using static DevOnBike.Heimdall.Cryptography.ChaCha20Constants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439) using the Bouncy Castle cipher.
    /// <para>
    /// SECURITY NOTE: the 96-bit nonce is generated randomly per message. With random
    /// nonces a single key must not protect more than ~2^32 messages, or the risk of a
    /// nonce collision (which is catastrophic for Poly1305) becomes non-negligible.
    /// For high-volume or long-lived keys use <see cref="BouncyCastleXChaCha20Poly1305"/>
    /// (192-bit nonce), which is designed for safe random nonce generation.
    /// </para>
    /// </summary>
    public class BouncyCastleChaCha20Poly1305 : AbstractChaCha20Poly1305, IChaCha20Poly1305
    {
        private readonly IRandom _random;

        public BouncyCastleChaCha20Poly1305(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc/>
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var chacha = CreateCipher();
            var output = new byte[GetEncryptionTotalLength(toEncrypt)];
            var nonce = CreateNonceBuffer();

            // key material lives only in a pinned, zeroed-on-dispose buffer
            using var safeKey = SafeByteArray.Create(KeySizeInBytes);

            key.Fill(safeKey);

            _random.Fill(nonce);

            Init(chacha, true, safeKey, nonce);

            var result = chacha.DoFinal(toEncrypt); // encrypted + tag
            var encrypted = new ReadOnlySpan<byte>(result, 0, result.Length - TagSizeInBytes);
            var tag = new ReadOnlySpan<byte>(result, result.Length - TagSizeInBytes, TagSizeInBytes);

            FillNonce(output, nonce);
            FillTag(output, tag);
            FillData(output, encrypted);

            return output; // nonce + tag + encrypted
        }

        /// <inheritdoc/>
        public byte[] Decrypt(ISecret key, byte[] toDecrypt)
        {
            if (toDecrypt.Length < NonceSizeInBytes + TagSizeInBytes)
            {
                throw new ArgumentException("Ciphertext too short.", nameof(toDecrypt));
            }

            var chacha = CreateCipher();
            var nonce = CreateNonceBuffer();
            var tag = CreateTagBuffer();

            using var safeKey = SafeByteArray.Create(KeySizeInBytes);

            key.Fill(safeKey);

            ExtractNonce(toDecrypt, nonce);
            ExtractTag(toDecrypt, tag);

            var encryptedLength = toDecrypt.Length - NonceSizeInBytes - TagSizeInBytes;
            var toProcess = new byte[toDecrypt.Length - NonceSizeInBytes]; // encrypted + tag

            Buffer.BlockCopy(toDecrypt, toDecrypt.Length - encryptedLength, toProcess, 0, encryptedLength); // encrypted
            Buffer.BlockCopy(tag, 0, toProcess, encryptedLength, TagSizeInBytes); // tag

            Init(chacha, false, safeKey, nonce);

            return chacha.DoFinal(toProcess);
        }

        private static void Init(IBufferedCipher cipher, bool forEncryption, ReadOnlySpan<byte> key, byte[] nonce)
        {
            cipher.Init(forEncryption, new AeadParameters(new KeyParameter(key), 16 * 8, nonce));
        }

        private static IBufferedCipher CreateCipher()
        {
            return CipherUtilities.GetCipher("CHACHA20_POLY1305");
        }
    }
}