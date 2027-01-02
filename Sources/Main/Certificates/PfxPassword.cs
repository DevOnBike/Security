using System.Text;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// The password in the two forms that a PFX file needs: its UTF-8 bytes for PBKDF2, and UTF-16 (big endian) with two
    /// zero bytes at the end for the derivation of PKCS #12 (RFC 7292, appendix B.1). The caller holds and wipes the buffers.
    /// </summary>
    internal readonly ref struct PfxPassword(ReadOnlySpan<byte> utf8, ReadOnlySpan<byte> bigEndian)
    {
        public ReadOnlySpan<byte> Utf8 { get; } = utf8;

        public ReadOnlySpan<byte> BigEndian { get; } = bigEndian;

        /// <summary>
        /// The other reading of "no password": nothing at all, and not an empty text with its two zero bytes. Programs write
        /// both, and only the MAC tells which one.
        /// </summary>
        public PfxPassword WithoutText => new(Utf8, []);

        /// <summary>The length of <see cref="BigEndian"/> for a password of this many UTF-8 bytes, at most.</summary>
        public static int MaxBigEndianLength(int utf8Length) => checked(2 * utf8Length + 2);

        /// <summary>Writes the big-endian form and its two zero bytes. Returns the length, or null when the bytes are not UTF-8.</summary>
        public static int? Encode(ReadOnlySpan<byte> utf8, Span<byte> bigEndian)
        {
            Span<char> units = stackalloc char[2];
            var length = 0;

            while (!utf8.IsEmpty)
            {
                if (Rune.DecodeFromUtf8(utf8, out var rune, out var consumed) != System.Buffers.OperationStatus.Done)
                {
                    units.Clear();

                    return null;
                }

                foreach (var unit in units[..rune.EncodeToUtf16(units)])
                {
                    bigEndian[length++] = (byte)(unit >> 8);
                    bigEndian[length++] = (byte)unit;
                }

                utf8 = utf8[consumed..];
            }

            units.Clear();
            bigEndian.Slice(length, 2).Clear();

            return length + 2;
        }
    }
}
