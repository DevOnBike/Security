using System.Security.Cryptography;

namespace DevOnBike.Heimdall
{
    /// <summary>
    /// A byte buffer for key material and other secrets that is zeroed
    /// (via <see cref="CryptographicOperations.ZeroMemory"/>) when disposed.
    /// <para>
    /// Zeroing a managed array is only reliable when the array cannot be moved by the GC
    /// (a moved array leaves an un-zeroed stale copy behind). Either:
    /// create the buffer with <see cref="Create(int)"/>, which allocates on the Pinned
    /// Object Heap and is therefore never moved, or pin an existing array
    /// (e.g. with <c>fixed</c>) for the lifetime of the wrapper.
    /// </para>
    /// <para>
    /// This is a best-effort defense-in-depth measure: always dispose with <c>using</c>;
    /// a forgotten dispose leaves the secret in memory (structs have no finalizers).
    /// </para>
    /// <para>
    /// What it does: the secret is in one place for a short time, and that place is wiped. What it does not do: the
    /// buffer is ordinary process memory. It can be written to the page file or to a hibernation file, it is in a
    /// memory dump that is made while the buffer is in use, and code in the same process, an administrator and a copy
    /// of the machine (a snapshot) can read it. The libraries that do the cryptography (Bouncy Castle, the provider of
    /// the operating system) make copies of a key that this type cannot reach, and so does a caller who holds the
    /// secret in a <see cref="string"/> or in an array of their own. A key that must be safe from these belongs
    /// outside the process: in a hardware module, a key service or a key store of the operating system.
    /// </para>
    /// </summary>
    public readonly struct SafeByteArray : IDisposable
    {
        public int Length => _buffer?.Length ?? 0;
        public Span<byte> Span => _buffer;
        public ReadOnlySpan<byte> ReadOnlySpan => _buffer;

        private readonly byte[] _buffer;

        /// <summary>
        /// Wraps <paramref name="buffer"/> without copying it: <see cref="Dispose"/> zeroes the caller's array. The wipe
        /// is reliable only when the array cannot move (see the type); <see cref="Create(int)"/> gives such an array.
        /// </summary>
        public SafeByteArray(byte[] buffer)
        {
            _buffer = buffer;
        }

        /// <summary>
        /// Allocates a zero-initialized buffer of <paramref name="length"/> bytes on the
        /// Pinned Object Heap. The GC never relocates it, so <see cref="Dispose"/> is
        /// guaranteed to wipe the only copy — no <c>fixed</c> statement needed at the call site.
        /// </summary>
        public static SafeByteArray Create(int length)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length);

            return new SafeByteArray(GC.AllocateArray<byte>(length, pinned: true));
        }

        /// <summary>Overwrites the buffer with zeros. Does not throw.</summary>
        public void Dispose()
        {
            try
            {
                CryptographicOperations.ZeroMemory(_buffer);
            }
            catch
            {
                // CA1065: Do not raise exceptions in unexpected locations
            }
        }

        public static implicit operator byte[](SafeByteArray sb)
        {
            return sb._buffer;
        }

        public static implicit operator Span<byte>(SafeByteArray sb)
        {
            return sb._buffer;
        }

        public static implicit operator ReadOnlySpan<byte>(SafeByteArray sb)
        {
            return sb._buffer;
        }
    }
}
