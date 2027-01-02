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
        // the decrypted copy, which this read wipes; null in the default value
        private readonly byte[]? _plain;

        internal SecretAccess(byte[] plain)
        {
            _plain = plain;
        }

        /// <summary>The secret, until <see cref="Dispose"/>. Do not copy it to memory that nobody wipes.</summary>
        public ReadOnlySpan<byte> Span => _plain;

        /// <summary>The length of the secret in bytes.</summary>
        public int Length => Span.Length;

        /// <summary>
        /// Wipes the decrypted copy and ends the read, for this value and for every copy of it. A second call does
        /// nothing. Does not throw.
        /// </summary>
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_plain);
        }
    }
}
