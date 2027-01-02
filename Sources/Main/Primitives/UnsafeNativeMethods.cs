using System.Runtime.InteropServices;
namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// The calls of the operating system that the library makes itself, all in this class. The form is that of
    /// Microsoft's own code (<c>UnsafeNativeMethods</c> of ASP.NET Core Data Protection, <c>Interop</c> of the .NET
    /// runtime): one internal partial class, the library names as constants, <c>LibraryImport</c> declarations whose
    /// code the compiler generates, one link per function. Today the calls serve <see cref="SecretPages"/> only.
    /// </summary>
    /// <remarks>
    /// The C library is called directly. The .NET runtime calls it through a layer of native code that hides the
    /// differences between systems; this library has no such layer, so each constant below is valid for the systems
    /// that its name or its comment states, and <see cref="SecretPages"/> makes these calls in a 64-bit process on
    /// Linux and macOS only. There the last argument of <c>mmap</c> has the size of a pointer. No declaration asks
    /// for the last error: the callers read the result only.
    /// </remarks>
    internal static partial class UnsafeNativeMethods
    {
        private const string KERNEL32_LIB = "kernel32.dll";
        private const string LIBC_LIB = "libc";

        /*
         * KERNEL32.DLL
         */

        internal const uint MEM_COMMIT = 0x1000;
        internal const uint MEM_RESERVE = 0x2000;
        internal const uint MEM_RELEASE = 0x8000;
        internal const uint PAGE_NOACCESS = 0x01;
        internal const uint PAGE_READONLY = 0x02;
        internal const uint PAGE_READWRITE = 0x04;

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc
        [LibraryImport(KERNEL32_LIB)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint VirtualAlloc(nint lpAddress, nuint dwSize, uint flAllocationType, uint flProtect);

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect
        [LibraryImport(KERNEL32_LIB)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool VirtualProtect(nint lpAddress, nuint dwSize, uint flNewProtect, out uint lpflOldProtect);

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtuallock
        [LibraryImport(KERNEL32_LIB)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool VirtualLock(nint lpAddress, nuint dwSize);

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualunlock
        [LibraryImport(KERNEL32_LIB)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool VirtualUnlock(nint lpAddress, nuint dwSize);

        // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualfree
        [LibraryImport(KERNEL32_LIB)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool VirtualFree(nint lpAddress, nuint dwSize, uint dwFreeType);

        /*
         * C LIBRARY (Linux and macOS, 64-bit process)
         */

        internal const int PROT_NONE = 0;
        internal const int PROT_READ = 1;
        internal const int PROT_WRITE = 2;
        internal const int MAP_PRIVATE = 0x02;
        internal const int MAP_ANONYMOUS_LINUX = 0x20;
        internal const int MAP_ANON_MACOS = 0x1000;

        /// <summary>Linux only.</summary>
        internal const int MADV_DONTDUMP = 16;

        /// <summary>The result of <see cref="MMap"/> for a failure.</summary>
        internal const nint MAP_FAILED = -1;

        // https://man7.org/linux/man-pages/man2/mmap.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "mmap")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial nint MMap(nint addr, nuint length, int prot, int flags, int fd, nint offset);

        // https://man7.org/linux/man-pages/man2/munmap.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "munmap")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial int MUnmap(nint addr, nuint length);

        // https://man7.org/linux/man-pages/man2/mprotect.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "mprotect")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial int MProtect(nint addr, nuint length, int prot);

        // https://man7.org/linux/man-pages/man2/mlock.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "mlock")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial int MLock(nint addr, nuint length);

        // https://man7.org/linux/man-pages/man2/munlock.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "munlock")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial int MUnlock(nint addr, nuint length);

        // https://man7.org/linux/man-pages/man2/madvise.2.html
        [LibraryImport(LIBC_LIB, EntryPoint = "madvise")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        internal static partial int MAdvise(nint addr, nuint length, int advice);
    }
}
