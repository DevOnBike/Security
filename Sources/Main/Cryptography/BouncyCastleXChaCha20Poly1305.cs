using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System.Runtime.CompilerServices;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using static DevOnBike.Heimdall.Cryptography.XChaCha20Constants;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Implements XChaCha20-Poly1305 authenticated encryption using the Bouncy Castle library.
    /// </summary>
    public class BouncyCastleXChaCha20Poly1305 : AbstractXChaCha20Poly1305, IXChaCha20Poly1305
    {
        private readonly IRandom _random;

        public BouncyCastleXChaCha20Poly1305(IRandom random)
        {
            _random = random;
        }

        /// <inheritdoc/>
        public byte[] Encrypt(ISecret key, byte[] toEncrypt)
        {
            var chacha = CreateCipher();
            var output = new byte[GetEncryptionTotalLength(toEncrypt)];
            var nonce = CreateNonceBuffer();

            // key material (key + derived sub-key) lives only in pinned, zeroed-on-dispose buffers
            using var safeKey = SafeByteArray.Create(KeySizeInBytes);
            using var safeSubKey = SafeByteArray.Create(SubKeySizeInBytes);

            key.Fill(safeKey);

            // 1. Generate the 24-byte nonce.
            _random.Fill(nonce);

            // 2. Derive the sub-key using HChaCha20.
            HChaCha20.DeriveSubKey(safeKey, new ReadOnlySpan<byte>(nonce, 0, 16), safeSubKey.Span);

            // 3. Prepare the 12-byte nonce for the ChaCha20 engine.
            var chaChaNonce = new byte[12];
            // The first 4 bytes are 0, the rest is the last part of the original nonce.
            Buffer.BlockCopy(nonce, 16, chaChaNonce, 4, 8);

            // 4. Encrypt using Bouncy Castle's engine.
            Init(chacha, true, safeSubKey, chaChaNonce);

            var result = chacha.DoFinal(toEncrypt); // encrypted + tag

            // 5. Combine into a single payload: nonce + cipher text (which includes the tag)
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
            using var safeSubKey = SafeByteArray.Create(SubKeySizeInBytes);

            key.Fill(safeKey);

            // 1. Deconstruct the payload: nonce + tag + encrypted
            ExtractNonce(toDecrypt, nonce);
            ExtractTag(toDecrypt, tag);

            var encryptedLength = toDecrypt.Length - NonceSizeInBytes - TagSizeInBytes;
            var toProcess = new byte[toDecrypt.Length - NonceSizeInBytes]; // encrypted + tag

            Buffer.BlockCopy(toDecrypt, toDecrypt.Length - encryptedLength, toProcess, 0, encryptedLength); // encrypted
            Buffer.BlockCopy(tag, 0, toProcess, encryptedLength, TagSizeInBytes); // tag

            // 2. Derive the sub-key using HChaCha20.
            HChaCha20.DeriveSubKey(safeKey, new ReadOnlySpan<byte>(nonce, 0, 16), safeSubKey.Span);

            // 3. Prepare the 12-byte nonce for the ChaCha20 engine.
            var chaChaNonce = new byte[12];
            Buffer.BlockCopy(nonce, 16, chaChaNonce, 4, 8);

            // 4. Decrypt using Bouncy Castle's engine.
            Init(chacha, false, safeSubKey, chaChaNonce);

            return chacha.DoFinal(toProcess);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static IBufferedCipher CreateCipher()
        {
            return CipherUtilities.GetCipher("CHACHA20_POLY1305");
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Init(IBufferedCipher cipher, bool forEncryption, ReadOnlySpan<byte> subKey, byte[] nonce)
        {
            cipher.Init(forEncryption, new AeadParameters(new KeyParameter(subKey), TagSizeInBytes * 8, nonce));
        }
    }
}
