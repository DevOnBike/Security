namespace DevOnBike.Security.Tests
{
    /// <summary>What a test of <c>ProtectedSecret</c> needs from the operating system.</summary>
    public enum SystemFeature
    {
        /// <summary>The test asks the system for the state of a page (Windows: <c>VirtualQuery</c>; Linux: <c>/proc/self/smaps</c>).</summary>
        PageState,

        /// <summary>The test lets another process write a full dump of the test process (Windows: <c>MiniDumpWriteDump</c>; Linux: <c>createdump</c> of the runtime).</summary>
        FullDump,

        /// <summary>The test needs Linux, and a system that locks a page for this process (a lock limit above zero).</summary>
        MemoryLockOnLinux,

        /// <summary>
        /// <see cref="FullDump"/>, on a system where the import of an RSA key leaves nothing in released memory: Windows, or
        /// Linux with glibc and <c>GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0</c>.
        /// </summary>
        FullDumpAndNoKeyInReleasedMemory
    }
}
