using System.Runtime.CompilerServices;
using System.Security.Cryptography;
namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// A stack-only wrapper for secret material held in a <see cref="Span{T}"/>
    /// (typically <c>stackalloc</c>), zeroed when disposed. Stack memory is never
    /// relocated by the GC, so the wipe is reliable for the wrapped region.
    /// Always dispose with <c>using</c>.
    /// </summary>
    public readonly ref struct SafeByteSpan : IDisposable
    {
        public Span<byte> Buffer { get; }

        public int Length => Buffer.Length;
        
        public ReadOnlySpan<byte> ReadOnlySpan => Buffer;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public SafeByteSpan(Span<byte> buffer)
        {
            Buffer = buffer;
        }

        public static implicit operator Span<byte>(SafeByteSpan safe) => safe.Buffer;
        public static implicit operator ReadOnlySpan<byte>(SafeByteSpan safe) => safe.Buffer;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(Buffer);
        }
    }
}
