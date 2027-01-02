using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>Options of <see cref="ProtectedSecret"/>.</summary>
    internal sealed class ProtectedSecretOptions
    {
        internal static readonly ProtectedSecretOptions Default = new();

        /// <summary>
        /// The protections that the caller does not work without. <c>Create</c> throws
        /// <see cref="SecretProtectionException"/> when the system did not give one of them; the secret is wiped first.
        /// The default requires nothing: <c>Create</c> takes what the system gives and reports it in
        /// <see cref="ProtectedSecret.Protection"/>. A limit on locked memory is usual: in a test with a limit of
        /// 64 KB in a Linux container 16 secrets got a lock, and on Windows with its default working set 44 did. So
        /// require <see cref="SecretProtection.LockedInMemory"/> only where the limit is known. On Windows and macOS a
        /// secret never has both that value and <see cref="SecretProtection.NoAccessAtRest"/>.
        /// </summary>
        public SecretProtection Required { get; init; } = SecretProtection.None;

        /// <summary>
        /// <c>true</c> (the default): the pages have no access between two uses, and each use changes the protection
        /// of the pages twice (measured: about 0.7 microseconds on Linux and 1.5 on Windows). <c>false</c>: the pages stay readable and are
        /// not writable; for a key that is read at a high rate, and on Windows and macOS for a secret that must be
        /// locked in physical memory
        /// (<see cref="SecretProtection.LockedInMemory"/>).
        /// </summary>
        public bool NoAccessAtRest { get; init; } = true;

        /// <summary>For the tests: take the array of the runtime, as on a platform without pages.</summary>
        internal bool WithoutSystemPages { get; init; }
    }
}
