using System.Security.Cryptography;
namespace DevOnBike.Heimdall.Primitives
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
        /// <summary>
        /// For the tests of this repository. When it is set, it gets each array that this class makes, and so each
        /// buffer of <see cref="SafeByteArray.Create(int)"/>, at the moment of the allocation. A test reads all buffers
        /// of one operation after the operation and requires zeros in them; that is the only way to see a buffer
        /// that stays inside one method. A buffer on the stack is not an array and is not reported. It is <c>null</c> in a product and the library never sets it. It opens
        /// nothing: code that can set an internal field of a process can read the memory of that process.
        /// </summary>
        internal static Action<byte[]>? Observer;

        /// <summary>A zeroed array of <paramref name="length"/> bytes that never moves.</summary>
        public static byte[] Allocate(int length)
        {
            return Seen(GC.AllocateArray<byte>(length, pinned: true));
        }

        /// <summary>A copy of <paramref name="source"/> in an array that never moves. The source is not changed.</summary>
        public static byte[] Copy(ReadOnlySpan<byte> source)
        {
            var copy = Seen(GC.AllocateUninitializedArray<byte>(source.Length, pinned: true));

            source.CopyTo(copy);

            return copy;
        }

        // Every secret buffer that the library allocates on the heap comes from this class, so this is the one place
        // that reports. A buffer on the stack (SafeByteSpan over stackalloc) is not reported.
        private static byte[] Seen(byte[] buffer)
        {
            Observer?.Invoke(buffer);

            return buffer;
        }

        /// <summary>
        /// For an array that another library has just made and that nobody else holds: copies it into an array that
        /// never moves and wipes <paramref name="fresh"/>. That library can have left copies of its own.
        /// </summary>
        public static byte[] Own(byte[] fresh)
        {
            ArgumentNullException.ThrowIfNull(fresh);

            try
            {
                return Copy(fresh);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fresh); // also when the copy could not be made
            }
        }
    }
}
