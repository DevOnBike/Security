using System.Globalization;
using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary>Asks the operating system, not the library, what a page is.</summary>
    internal static class SecretPagesProbe
    {
        public static bool CanAskTheSystem => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();

        public static PageState StateOf(nint address)
        {
            if (OperatingSystem.IsWindows())
            {
                if (TestNativeMethods.VirtualQuery(address, out var info, (nuint)Marshal.SizeOf<MemoryBasicInformation>()) == 0)
                {
                    return PageState.NotMapped;
                }

                return info.State switch
                {
                    TestNativeMethods.MEM_FREE => PageState.NotMapped,
                    TestNativeMethods.MEM_RESERVE => PageState.Reserved,
                    _ => info.Protect switch
                    {
                        0x01 => PageState.NoAccess,
                        0x02 => PageState.ReadOnly,
                        0x04 => PageState.ReadWrite,
                        _ => PageState.Other
                    }
                };
            }

            return LinuxMapping(address) is { } mapping
                ? mapping.Permissions switch
                {
                    "---p" => PageState.NoAccess,
                    "r--p" => PageState.ReadOnly,
                    "rw-p" => PageState.ReadWrite,
                    _ => PageState.Other
                }
                : PageState.NotMapped;
        }

        /// <summary>
        /// Is the page locked in physical memory. Windows answers for a page that is in the working set only, so call
        /// this inside a read, after a byte of the page was read.
        /// </summary>
        public static bool IsLocked(nint address)
        {
            if (OperatingSystem.IsWindows())
            {
                var info = new WorkingSetExInformation { VirtualAddress = address };

                Assert.True(TestNativeMethods.K32QueryWorkingSetEx(TestNativeMethods.GetCurrentProcess(), ref info, (uint)Marshal.SizeOf<WorkingSetExInformation>()), "QueryWorkingSetEx failed");
                Assert.True((info.Attributes & 1) == 1, "the page is not in the working set, so Windows does not say if it is locked");

                return ((info.Attributes >> 22) & 1) == 1;
            }

            return LinuxFlags(address).Contains("lo");
        }

        /// <summary>
        /// Linux: does the system lock a page for this process now. Asks the system with a page of its own, so a
        /// library that asks for no lock does not decide which tests run.
        /// </summary>
        public static bool LinuxGivesAMemoryLock()
        {
            if (!OperatingSystem.IsLinux())
            {
                return false;
            }

            var page = GC.AllocateArray<byte>(1, pinned: true);
            var address = Marshal.UnsafeAddrOfPinnedArrayElement(page, 0);

            // Linux takes the start of the page that holds the address
            if (TestNativeMethods.MLock(address, 1) != 0)
            {
                return false;
            }

            _ = TestNativeMethods.MUnlock(address, 1);
            GC.KeepAlive(page);

            return true;
        }

        /// <summary>Linux: the mark of <c>MADV_DONTDUMP</c>.</summary>
        public static bool HasNoDumpMark(nint address) => LinuxFlags(address).Contains("dd");

        /// <summary>Windows: reads the own process as a debugger and a dump writer do.</summary>
        public static bool TryReadAsAnotherProcessDoes(nint address, byte[] destination)
        {
            return TestNativeMethods.ReadProcessMemory(TestNativeMethods.GetCurrentProcess(), address, destination, (nuint)destination.Length, out var read) && read == (nuint)destination.Length;
        }

        private static string[] LinuxFlags(nint address)
        {
            var mapping = LinuxMapping(address);

            Assert.True(mapping.HasValue, "the address is in no mapping");

            return mapping.Value.Flags;
        }

        private static (string Permissions, string[] Flags)? LinuxMapping(nint address)
        {
            string permissions = null;

            foreach (var line in File.ReadLines("/proc/self/smaps"))
            {
                var dash = line.IndexOf('-');
                var space = line.IndexOf(' ');

                if (dash > 0 && space > dash
                    && long.TryParse(line.AsSpan(0, dash), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var from)
                    && long.TryParse(line.AsSpan(dash + 1, space - dash - 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var to))
                {
                    permissions = address >= from && address < to ? line.Substring(space + 1, 4) : null;
                }
                else if (permissions != null && line.StartsWith("VmFlags:", StringComparison.Ordinal))
                {
                    return (permissions, line[8..].Split(' ', StringSplitOptions.RemoveEmptyEntries));
                }
            }

            return null;
        }
    }
}
