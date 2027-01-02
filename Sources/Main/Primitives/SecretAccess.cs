using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// One open read of a secret, from <see cref="ProtectedSecret.Open"/> or <see cref="SealedSecret.Open"/>.
    /// <see cref="Dispose"/> ends the read, so hold it in a <c>using</c>:
    /// <code>
    /// using var access = key.Open();
    ///
    /// var tag = HMACSHA256.HashData(access.Span, message);
    /// </code>
    /// It is the same read as <c>Expose</c> with a delegate, in the form of a <c>using</c>. Use it where a delegate
    /// is awkward: two secrets at one time, an early <c>return</c>, a long method.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>What this form does not do for you, and <c>Expose</c> does.</b> With <c>Expose</c> the library ends the
    /// read itself. Here the caller ends it, and the compiler does not check that:
    /// </para>
    /// <list type="bullet">
    /// <item>Without <see cref="Dispose"/> the read never ends. The pages of a <see cref="ProtectedSecret"/> stay
    /// readable, the <c>Dispose</c> of that secret wipes nothing, because it waits for this read, and the secret is
    /// never collected: the library keeps a secret with an open read alive, so that its pages are not freed under
    /// the span. The decrypted copy of a <see cref="SealedSecret"/> is never wiped. No error shows any of this.</item>
    /// <item><see cref="Span"/> is valid until <see cref="Dispose"/>, and a read of it after that is a defect
    /// whatever it gives. For a <see cref="ProtectedSecret"/> without access at rest it is a read of pages without
    /// access, which stops the process and is no exception that code can catch. Where the pages stay readable
    /// between two uses (<see cref="ProtectedSecretOptions.NoAccessAtRest"/> is <c>false</c>, or the platform has no
    /// pages) it still gives the secret, until the secret is disposed: then it gives zeros, or memory that was
    /// freed and can belong to something else. For a <see cref="SealedSecret"/> it gives zeros. Do not return the
    /// span and do not keep it.</item>
    /// </list>
    /// <para>
    /// <b>What the type does do.</b> It is a <c>ref struct</c>: it cannot be a field of a class, cannot be boxed,
    /// cannot be captured by a lambda and cannot live across an <c>await</c>. A second <see cref="Dispose"/> does
    /// nothing. A copy of the value is the same read and not a second one: the <c>Dispose</c> of one copy ends the
    /// read for all of them. It cannot end another read of the same secret: each read of a
    /// <see cref="ProtectedSecret"/> has a ticket, and the secret ends a ticket once; each read of a
    /// <see cref="SealedSecret"/> has a buffer of its own.
    /// </para>
    /// <para>
    /// The value belongs to the thread that made it. The secret behind it is safe for use from several threads, and
    /// each thread opens a read of its own.
    /// </para>
    /// </remarks>
    public readonly ref struct SecretAccess
    {
        private readonly ReadOnlySpan<byte> _span;

        // the secret whose pages this read keeps open, with the ticket of this read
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

        /// <summary>
        /// The secret. Valid until <see cref="Dispose"/>; see the remarks of the type. Do not copy it to memory that
        /// is not wiped.
        /// </summary>
        public ReadOnlySpan<byte> Span => _span;

        /// <summary>The length of the secret in bytes.</summary>
        public int Length => _span.Length;

        /// <summary>
        /// Ends the read, for this value and for every copy of it: the pages of a <see cref="ProtectedSecret"/> close
        /// when no other read is open, and the decrypted copy of a <see cref="SealedSecret"/> is wiped. A second
        /// call does nothing. Does not throw.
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
