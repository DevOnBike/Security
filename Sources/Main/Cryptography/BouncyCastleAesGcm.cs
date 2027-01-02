using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using static DevOnBike.Heimdall.Cryptography.AesGcmConstants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// AES-256-GCM (NIST SP 800-38D) using the Bouncy Castle cipher.
    /// Payload layout: nonce + tag + ciphertext — byte-compatible with <see cref="MicrosoftAesGcm"/>.
    /// <para>
    /// SECURITY NOTE: the 96-bit nonce is generated randomly per message. With random
    /// nonces a single key must not protect more than ~2^32 messages (SP 800-38D limits
    /// random-IV usage), or the risk of a nonce collision becomes non-negligible.
    /// For high-volume or long-lived keys use <see cref="BouncyCastleXChaCha20Poly1305"/>.
    /// </para>
    /// </summary>
    public class BouncyCastleAesGcm : IAesGcm
    {
        private readonly IRandom _random;

        public BouncyCastleAesGcm(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc />
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var output = new byte[NonceSizeInBytes + TagSizeInBytes + toEncrypt.Length];
            var nonce = new byte[NonceSizeInBytes];

            _random.Fill(nonce);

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
                // the platform raises AuthenticationTagMismatchException here; CryptographicException is the base type of both
                throw InvalidCiphertextException.TagMismatch(e);
            }

            return output; // decrypted data only
        }

        private static GcmBlockCipher CreateCipher(bool forEncryption, ReadOnlySpan<byte> key, byte[] nonce)
        {
            var cipher = new GcmBlockCipher(AesUtilities.CreateEngine());

            cipher.Init(forEncryption, new AeadParameters(new KeyParameter(key), TagSizeInBytes * 8, nonce));

            return cipher;
        }
    }
}
