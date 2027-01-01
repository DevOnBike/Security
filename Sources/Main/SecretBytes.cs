using System.Security.Cryptography;

namespace DevOnBike.Heimdall
{
    /// <summary>
    /// Arrays for secret bytes that a method must return or pass on as <c>byte[]</c>. They are allocated where the
    /// garbage collector never moves them (the Pinned Object Heap), so the wipe of whoever holds the array does not
    /// leave an earlier copy of that array behind. The copies that the library that computed the secret made are not
    /// reached by it. For a buffer that lives inside one method, prefer <see cref="SafeByteArray.Create(int)"/> with a
    /// <c>using</c>. What such a buffer does not protect against is stated on <see cref="SafeByteArray"/>.
    /// </summary>
    internal static class SecretBytes
    {
        /// <summary>A zeroed array of <paramref name="length"/> bytes that never moves.</summary>
        public static byte[] Allocate(int length)
        {
            return GC.AllocateArray<byte>(length, pinned: true);
        }

        /// <summary>A copy of <paramref name="source"/> in an array that never moves. The source is not changed.</summary>
        public static byte[] Copy(ReadOnlySpan<byte> source)
        {
            var copy = GC.AllocateUninitializedArray<byte>(source.Length, pinned: true);

            source.CopyTo(copy);

            return copy;
        }

        /// <summary>
        /// For an array that another library has just made and that nobody else holds: copies it into an array that
        /// never moves and wipes <paramref name="fresh"/>. That library can have left copies of its own.
        /// </summary>
        public static byte[] Own(byte[] fresh)
        {
            ArgumentNullException.ThrowIfNull(fresh);

            var copy = Copy(fresh);

            CryptographicOperations.ZeroMemory(fresh);

            return copy;
        }
    }
}
