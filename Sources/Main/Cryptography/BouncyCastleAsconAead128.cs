using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using static DevOnBike.Heimdall.Cryptography.AsconConstants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Ascon-AEAD128 (NIST SP 800-232) using Bouncy Castle.
    /// Payload layout: nonce + tag + ciphertext.
    /// Designed for constrained environments (IoT, embedded); for bulk server-side
    /// encryption prefer AES-256-GCM or (X)ChaCha20-Poly1305, which have larger keys
    /// and hardware acceleration. The 128-bit random nonce is generated per message.
    /// </summary>
    public class BouncyCastleAsconAead128 : IAsconAead128
    {
        private readonly IRandom _random;

        public BouncyCastleAsconAead128(IRandom random)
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

        private static AsconAead128 CreateCipher(bool forEncryption, ReadOnlySpan<byte> key, byte[] nonce)
        {
            var cipher = new AsconAead128();

            cipher.Init(forEncryption, new ParametersWithIV(new KeyParameter(key), nonce));

            return cipher;
        }
    }
}
