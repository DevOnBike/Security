using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// One open read of a <see cref="SealedSecret"/>, from <see cref="SealedSecret.Open"/>. <see cref="Span"/> is the
    /// secret, and <see cref="Dispose"/> wipes it. Hold it in a <c>using</c>:
    /// <code>
    /// using var open = key.Open();
    ///
    /// byte[] tag = HMACSHA256.HashData(open.Span, message);
    /// </code>
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>What you must do.</b> Write the <c>using</c>: without <see cref="Dispose"/> the decrypted copy is never
    /// wiped, and no error shows that. Do not return the span, do not keep it and do not copy it to memory that
    /// nobody wipes: after <see cref="Dispose"/> it reads zeros.
    /// </para>
    /// <para>
    /// <b>What the type does for you.</b> It is a <c>ref struct</c>: it cannot be a field of a class, cannot be boxed,
    /// cannot be captured by a lambda and cannot live across an <c>await</c>. A second <see cref="Dispose"/> does
    /// nothing. A copy of the value is the same read. Each call of <c>Open</c> has a buffer of its own, so the end of
    /// one read changes no other read. The value belongs to the thread that made it; the secret behind it is safe for
    /// use from several threads, and each thread opens a read of its own.
    /// </para>
    /// </remarks>
    public readonly ref struct SecretAccess
    {
        private readonly ReadOnlySpan<byte> _span;

        // For a read of ProtectedSecret.Open, which is internal: the secret whose pages this read keeps open, with the
        // ticket of this read. A span over pages that closed stops the process, so such a read stays in the library.
        private readonly ProtectedSecret? _pages;
        private readonly long _ticket;

        // the decrypted copy of a sealed secret, which this read wipes
        private readonly byte[]? _plain;

        internal SecretAccess(ProtectedSecret pages, long ticket, ReadOnlySpan<byte> span)
        {
            _pages = pages;
            _ticket = ticket;
            _span = span;
        }

        internal SecretAccess(byte[] plain)
        {
            _plain = plain;
            _span = plain;
        }

        /// <summary>The secret, until <see cref="Dispose"/>. Do not copy it to memory that nobody wipes.</summary>
        public ReadOnlySpan<byte> Span => _span;

        /// <summary>The length of the secret in bytes.</summary>
        public int Length => _span.Length;

        /// <summary>
        /// Wipes the decrypted copy and ends the read, for this value and for every copy of it. A second call does
        /// nothing. Does not throw.
        /// </summary>
        public void Dispose()
        {
            _pages?.Leave(_ticket);

            if (_plain is not null)
            {
                CryptographicOperations.ZeroMemory(_plain);
            }
        }
    }
}
