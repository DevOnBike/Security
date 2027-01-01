using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The calls of the operating system that the tests make to ask it, and not the library, what a page is. Same form
    /// as <c>UnsafeNativeMethods</c> of the library.
    /// </summary>
    internal static partial class TestNativeMethods
    {
        private const string KERNEL32_LIB = "kernel32.dll";
        private const string LIBC_LIB = "libc";

        internal const uint MEM_RESERVE = 0x2000;
        internal const uint MEM_FREE = 0x10000;

        /// <summary>Linux: <c>PR_SET_PTRACER</c>, which process may read this one as a debugger does.</summary>
        internal const int PR_SET_PTRACER = 0x59616d61;

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualquery
        [LibraryImport(KERNEL32_LIB)]
        internal static partial nuint VirtualQuery(nint lpAddress, out MemoryBasicInformation lpBuffer, nuint dwLength);

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory
        [LibraryImport(KERNEL32_LIB)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool ReadProcessMemory(nint hProcess, nint lpBaseAddress, Span<byte> lpBuffer, nuint nSize, out nuint lpNumberOfBytesRead);

        // https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocess
        [LibraryImport(KERNEL32_LIB)]
        internal static partial nint GetCurrentProcess();

        // https://learn.microsoft.com/windows/win32/api/psapi/nf-psapi-queryworkingsetex
        [LibraryImport(KERNEL32_LIB)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool K32QueryWorkingSetEx(nint hProcess, ref WorkingSetExInformation pv, uint cb);

        // https://man7.org/linux/man-pages/man2/mlock.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "mlock")]
        internal static partial int MLock(nint addr, nuint length);

        // https://man7.org/linux/man-pages/man2/munlock.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "munlock")]
        internal static partial int MUnlock(nint addr, nuint length);

        // The C library declares prctl with variable arguments, and this declaration has fixed ones. The two agree on
        // x64 and Arm64, which is where ProcessDump uses it.
        // https://man7.org/linux/man-pages/man2/prctl.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "prctl")]
        internal static partial int PrCtl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);
    }
}
