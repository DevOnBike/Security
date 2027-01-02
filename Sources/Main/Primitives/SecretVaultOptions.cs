using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>Options of <see cref="SecretVault"/>. Without them a vault refuses a system that cannot keep its master key out of a dump.</summary>
    public sealed class SecretVaultOptions
    {
        internal static readonly SecretVaultOptions Default = new();

        /// <summary>
        /// The protections that the master key of the vault must have. <see cref="SecretVault.Create"/> throws
        /// <see cref="SecretProtectionException"/> when the system did not give one of them, and
        /// <see cref="SecretVault.Protection"/> says what it gave beyond them.
        /// <para>
        /// The default is <see cref="SecretProtection.SystemPages"/> and <see cref="SecretProtection.NoAccessAtRest"/>:
        /// a dump of the process between two uses does not hold the master key. Windows, Linux and macOS give this to a
        /// 64-bit process. For a core dump that the Linux kernel writes, the vault also needs
        /// <see cref="SecretProtection.ExcludedFromCoreDump"/>. It asks for that mark always; name it here, on Linux only,
        /// to refuse a system without it.
        /// </para>
        /// <para>
        /// <see cref="SecretProtection.None"/> accepts every system. Where the system has no such pages, the master key
        /// is then in an array that never moves, and every dump holds it.
        /// </para>
        /// <para>
        /// <see cref="SecretProtection.LockedInMemory"/> keeps the master key out of the page file. Linux gives it
        /// together with the default while its limit on locked memory allows 16 KB. Windows and macOS give one of the
        /// two: there, name it without <see cref="SecretProtection.NoAccessAtRest"/>, and a dump then holds the master
        /// key. The limit is <c>RLIMIT_MEMLOCK</c> on Linux, and the working set of the process on Windows.
        /// </para>
        /// </summary>
        public SecretProtection Required { get; init; } = SecretProtection.SystemPages | SecretProtection.NoAccessAtRest;

        /// <summary>For the tests: take the array of the runtime, as on a platform without pages.</summary>
        internal bool WithoutSystemPages { get; init; }

        /// <summary>The options of the <see cref="ProtectedSecret"/> that holds the master key.</summary>
        /// <param name="aClosedPageKeepsItsLock">What <see cref="SecretPages.KeepsItsLockWithoutAccess"/> says of this system.</param>
        internal ProtectedSecretOptions ForTheMasterKey(bool aClosedPageKeepsItsLock)
        {
            // Where a page has a lock or no access and never both, the caller chooses with the protections that it
            // names. If it names both, no form of the pages has them, and Create refuses.
            var theLockNeedsReadablePages = Required.HasFlag(SecretProtection.LockedInMemory)
                && !Required.HasFlag(SecretProtection.NoAccessAtRest)
                && !aClosedPageKeepsItsLock;

            return new ProtectedSecretOptions
            {
                Required = Required,
                NoAccessAtRest = !theLockNeedsReadablePages,
                WithoutSystemPages = WithoutSystemPages,
            };
        }
    }
}
