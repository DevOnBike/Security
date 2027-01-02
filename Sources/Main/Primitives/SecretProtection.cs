namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// What the operating system gave to the master key of a <see cref="SecretVault"/>. Each value is the result of a
    /// call that succeeded, not a request: read <see cref="SecretVault.Protection"/>, or name what you need in
    /// <see cref="SecretVaultOptions.Required"/>.
    /// </summary>
    [Flags]
    public enum SecretProtection
    {
        /// <summary>
        /// The key is in an array of the runtime that the garbage collector never moves (as
        /// <see cref="SafeByteArray.Create(int)"/>) and that is wiped by <c>Dispose</c>. Nothing else: every dump of the
        /// process holds it.
        /// </summary>
        None = 0,

        /// <summary>The key is in pages that the vault got from the operating system, outside the managed heap.</summary>
        SystemPages = 1,

        /// <summary>
        /// The page before the pages of the key and the page after them have no access, and the key ends at the
        /// last byte before the page after it. By the rules of the operating system a read or a write there is a
        /// fault; the tests ask the system for the state of these pages and do not cause the fault.
        /// </summary>
        GuardPages = 2,

        /// <summary>
        /// The pages of the key have no access, for any code of the process, while no secret of the vault is sealed or
        /// opened. A dump of the process that reads its memory as a debugger does (<c>MiniDumpWriteDump</c>,
        /// <c>createdump</c> of .NET) did not hold such a key in the tests. On Linux a process that may trace this one still reads the
        /// page through <c>/proc/&lt;pid&gt;/mem</c>.
        /// </summary>
        NoAccessAtRest = 4,

        /// <summary>
        /// The system keeps the pages in physical memory (<c>VirtualLock</c>, <c>mlock</c>): they do not go to the page
        /// file or the swap space. A hibernation file was not measured. Linux keeps the lock of a page without access. Windows does not, and macOS was not
        /// measured: on both the key has this value or <see cref="NoAccessAtRest"/>, never both, and
        /// <see cref="SecretVaultOptions.Required"/> chooses.
        /// </summary>
        LockedInMemory = 8,

        /// <summary>
        /// Linux: the kernel accepted the mark that asks it to leave the pages out of a core dump that it writes
        /// (<c>MADV_DONTDUMP</c>); in a test such a dump did not hold a secret with the mark, and it did hold a page
        /// without access that had no mark. The dump tool of .NET (<c>createdump</c>, <c>dotnet-dump</c>) does not
        /// obey the mark: it wrote a readable page that had it, and it left out a page without access.
        /// </summary>
        ExcludedFromCoreDump = 16,
    }
}
