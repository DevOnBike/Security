using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// The key derivation of PKCS #12 (RFC 7292, appendix B.2) over the hash functions of the platform, which has no public
    /// method for it.
    /// </summary>
    internal static class Pkcs12KeyDerivation
    {
        public static void DeriveKey(PfxKeyPurpose purpose, HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key)
        {
            var hashLength = PfxEncryptionScheme.HashLength(hash);      // u of the standard
            var blockLength = hashLength > 32 ? 128 : 64;               // v of the standard
            var saltLength = RoundUp(salt.Length, blockLength);
            var inputLength = saltLength + RoundUp(password.Length, blockLength);

            // D || I, where I = S || P
            using var input = SafeByteArray.Create(blockLength + inputLength);
            using var current = SafeByteArray.Create(hashLength);
            using var next = SafeByteArray.Create(hashLength);
            using var addend = SafeByteArray.Create(blockLength);

            var blocks = input.Span[blockLength..];

            input.Span[..blockLength].Fill((byte)purpose);
            Repeat(salt, blocks[..saltLength]);
            Repeat(password, blocks[saltLength..]);

            while (true)
            {
                CryptographicOperations.HashData(hash, input.ReadOnlySpan, current.Span);

                for (var i = 1; i < iterations; i++)
                {
                    CryptographicOperations.HashData(hash, current.ReadOnlySpan, next.Span);
                    next.ReadOnlySpan.CopyTo(current.Span);
                }

                if (key.Length <= hashLength)
                {
                    current.ReadOnlySpan[..key.Length].CopyTo(key);

                    return;
                }

                current.ReadOnlySpan.CopyTo(key);
                key = key[hashLength..];

                Repeat(current.ReadOnlySpan, addend.Span);

                for (var offset = 0; offset < blocks.Length; offset += blockLength)
                {
                    AddPlusOne(blocks.Slice(offset, blockLength), addend.ReadOnlySpan);
                }
            }
        }

        private static int RoundUp(int length, int blockLength) => (length + blockLength - 1) / blockLength * blockLength;

        /// <summary>Fills the destination with copies of the source, the last one cut. Both are empty or neither is.</summary>
        private static void Repeat(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            for (var i = 0; i < destination.Length; i++)
            {
                destination[i] = source[i % source.Length];
            }
        }

        /// <summary>block = (block + addend + 1) mod 2^(8 * length), both as big-endian numbers.</summary>
        private static void AddPlusOne(Span<byte> block, ReadOnlySpan<byte> addend)
        {
            var carry = 1;

            for (var i = block.Length - 1; i >= 0; i--)
            {
                carry += block[i] + addend[i];
                block[i] = (byte)carry;
                carry >>= 8;
            }
        }
    }
}
