using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// AES-256-GCM-SIV (RFC 8452) using Bouncy Castle.
    /// Payload layout: nonce + tag + ciphertext.
    /// SIV mode is deterministic for a fixed (key, nonce, plaintext), which is what
    /// makes nonce reuse survivable; this implementation still generates a fresh
    /// random 96-bit nonce per message, so equal plaintexts normally stay unlinkable.
    /// </summary>
    public class BouncyCastleAesGcmSiv : IAesGcmSiv
    {
        public const int KeySizeInBytes = 32; // AES-256
        public const int NonceSizeInBytes = 12; // 96-bit, fixed by RFC 8452
        public const int TagSizeInBytes = 16; // 128-bit, fixed by RFC 8452

        private readonly IRandom _random;

        public BouncyCastleAesGcmSiv(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc />
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var nonce = new byte[NonceSizeInBytes];

            _random.Fill(nonce);

            return Encrypt(key, nonce, toEncrypt);
        }

        internal byte[] Encrypt(ISecret key, byte[] nonce, byte[] toEncrypt)
        {
            var output = new byte[NonceSizeInBytes + TagSizeInBytes + toEncrypt.Length];

            using var safeKey = SafeByteArray.Create(KeySizeInBytes); // pinned: wipe on dispose is reliable

            key.Fill(safeKey);

            var cipher = CreateCipher(true, safeKey, nonce);

            var result = new byte[cipher.GetOutputSize(toEncrypt.Length)]; // ciphertext + tag
            var length = cipher.ProcessBytes(toEncrypt, 0, toEncrypt.Length, result, 0);

            cipher.DoFinal(result, length);

            // reorder Bouncy Castle's (ciphertext + tag) into nonce + tag + ciphertext
            Buffer.BlockCopy(nonce, 0, output, 0, NonceSizeInBytes);
            Buffer.BlockCopy(result, toEncrypt.Length, output, NonceSizeInBytes, TagSizeInBytes);
            Buffer.BlockCopy(result, 0, output, NonceSizeInBytes + TagSizeInBytes, toEncrypt.Length);

            return output; // nonce + tag + encrypted
        }

        /// <inheritdoc />
        public byte[] Decrypt(ISecret key, byte[] toDecrypt)
        {
            if (toDecrypt.Length < NonceSizeInBytes + TagSizeInBytes)
            {
                throw new ArgumentException("Ciphertext too short.", nameof(toDecrypt));
            }

            var cipherLength = toDecrypt.Length - NonceSizeInBytes - TagSizeInBytes;
            var nonce = new byte[NonceSizeInBytes];

            Buffer.BlockCopy(toDecrypt, 0, nonce, 0, NonceSizeInBytes);

            // Bouncy Castle expects ciphertext + tag
            var toProcess = new byte[cipherLength + TagSizeInBytes];

            Buffer.BlockCopy(toDecrypt, NonceSizeInBytes + TagSizeInBytes, toProcess, 0, cipherLength);
            Buffer.BlockCopy(toDecrypt, NonceSizeInBytes, toProcess, cipherLength, TagSizeInBytes);

            using var safeKey = SafeByteArray.Create(KeySizeInBytes); // pinned: wipe on dispose is reliable

            key.Fill(safeKey);

            var cipher = CreateCipher(false, safeKey, nonce);

            var output = new byte[cipher.GetOutputSize(toProcess.Length)];
            var length = cipher.ProcessBytes(toProcess, 0, toProcess.Length, output, 0);

            try
            {
                cipher.DoFinal(output, length);
            }
            catch (InvalidCipherTextException e)
            {
                // same exception family as the other AEAD implementations
                throw InvalidCiphertextException.TagMismatch(e);
            }

            return output; // decrypted data only
        }

        private static GcmSivBlockCipher CreateCipher(bool forEncryption, ReadOnlySpan<byte> key, byte[] nonce)
        {
            var cipher = new GcmSivBlockCipher(AesUtilities.CreateEngine());

            cipher.Init(forEncryption, new AeadParameters(new KeyParameter(key), TagSizeInBytes * 8, nonce));

            return cipher;
        }
    }
}
