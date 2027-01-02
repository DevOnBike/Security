using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A test that needs a facility of the operating system. Where the system does not have it, the test is reported as
    /// skipped, with the reason, and never as passed.
    /// </summary>
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class RequiresSystemFactAttribute : FactAttribute
    {
        public RequiresSystemFactAttribute(SystemFeature feature)
        {
            var possible = feature switch
            {
                SystemFeature.PageState => SecretPagesProbe.CanAskTheSystem,
                SystemFeature.FullDump => ProcessDump.IsPossible,
                SystemFeature.MemoryLockOnLinux => SecretPagesProbe.LinuxGivesAMemoryLock(),
                SystemFeature.FullDumpAndNoKeyInReleasedMemory => ProcessDump.IsPossible
                    && (OperatingSystem.IsWindows() || GlibcOverwritesReleasedMemory()),
                _ => false
            };

            if (!possible)
            {
                Skip = feature switch
                {
                    SystemFeature.PageState => "The tests have no way to ask this operating system for the state of a page: nothing here shows what the pages of a protected secret are between two reads.",
                    SystemFeature.FullDump => "The tests have no way to write a full dump of their own process on this operating system: nothing here shows what a dump holds.",
                    SystemFeature.FullDumpAndNoKeyInReleasedMemory => "OpenSSL releases memory with the RSA key in it on this system, or the tests cannot write a full dump here: a dump after a signature can hold the key (Sources/Main/Primitives/README.md). With glibc, set GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 to run this test.",
                    _ => "This is not Linux, or the system locks no page for this process (its limit on locked memory): nothing here shows that a secret at rest keeps its lock."
                };
            }
        }

        // musl has no such setting, and reads no variable of glibc
        private static bool GlibcOverwritesReleasedMemory()
        {
            var settings = (Environment.GetEnvironmentVariable("GLIBC_TUNABLES") ?? "").Split(':');
            var perturb = settings.Where(x => x.StartsWith("glibc.malloc.perturb=", StringComparison.Ordinal)).Select(x => x[21..]).LastOrDefault();

            return OperatingSystem.IsLinux()
                && !RuntimeInformation.RuntimeIdentifier.Contains("musl", StringComparison.Ordinal)
                && settings.Contains("glibc.malloc.tcache_count=0")
                && byte.TryParse(perturb, out var value) && value != 0;
        }
    }
}
