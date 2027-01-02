using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// Pages of the operating system for one secret: [no access] [data ... secret] [no access]. The secret ends at the
    /// last byte of the data pages. The handle is the base address; the finalizer of <see cref="SafeHandle"/> wipes
    /// and frees the pages of an owner that was never disposed, so this class has no finalizer of its own.
    /// </summary>
    /// <remarks>
    /// This file and <see cref="UnsafeNativeMethods"/> are the two places of the library that work with memory which
    /// the runtime does not manage. <see cref="Bytes"/> makes a span from an address, and the compiler checks nothing
    /// about that span. It is correct because <see cref="_secret"/> and <see cref="_length"/> are set once, from one
    /// allocation, and because <see cref="ProtectedSecret"/> gives the span to a reader only between <c>Open</c> and
    /// <c>Close</c> and frees the pages only when no reader is inside. The finalizer cannot run under a reader
    /// either: <c>Expose</c> and <c>WriteSecretIntoBuffer</c> use the secret again when the read ends, so it is alive
    /// during the read.
    /// </remarks>
    internal sealed class SecretPages : SafeHandle
    {
        /// <summary>
        /// For the tests: gets the address and the length of each secret after its wipe and before its pages go back
        /// to the system. <c>null</c> in a product; the library never sets it.
        /// </summary>
        internal static Action<nint, int>? Observer;

        private nint _data;
        private nuint _dataSize;
        private nuint _totalSize;
        private nint _secret;
        private int _length;
        private bool _locked;

        public SecretPages()
            : base(0, ownsHandle: true)
        {
        }

        /// <summary>
        /// Does a page keep its lock when it has no access. Linux: yes (measured; <c>smaps</c> shows the lock at
        /// rest). Windows: no (measured; <c>VirtualUnlock</c> of such a page fails with <c>ERROR_NOT_LOCKED</c>).
        /// macOS: not measured, so the owner gives the lock back there and does not report one.
        /// </summary>
        public static bool KeepsItsLockWithoutAccess => OperatingSystem.IsLinux();

        public override bool IsInvalid => handle == 0 || handle == -1;

        public nint Address => _secret;

        /// <summary>
        /// What the system gave when it mapped these pages: the pages and their guard pages, the lock and the mark
        /// for a core dump where that call succeeded. It is set once, in <see cref="Allocate"/>. What the
        /// secret has later (no access at rest, a lock that was given back) is the matter of the owner.
        /// </summary>
        public SecretProtection Granted { get; private set; }

        public unsafe Span<byte> Bytes => new((void*)_secret, _length);

        /// <summary>
        /// Gives pages with write access for a secret of <paramref name="length"/> bytes, or <c>null</c> where the
        /// platform has none for this class (not Windows, Linux or macOS, or a 32-bit process) or the system refused.
        /// </summary>
        public static SecretPages? Allocate(int length)
        {
            // The size arithmetic below, and the place of the secret at the end of its pages, need a length of 1 or more.
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

            if (!Environment.Is64BitProcess || !(OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()))
            {
                return null;
            }

            var pageSize = (nuint)Environment.SystemPageSize;
            var dataSize = ((nuint)length + pageSize - 1) / pageSize * pageSize;
#pragma warning disable HMD019 // an exception of madvise, the one call outside the try, leaves the pages to the finalizer of SafeHandle, which wipes them
            var pages = new SecretPages
#pragma warning restore HMD019
            {
                _dataSize = dataSize,
                _totalSize = dataSize + 2 * pageSize,
                _length = length,
            };

            try
            {
                if (!pages.Map(pageSize))
                {
                    pages.Dispose();

                    return null;
                }
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
            {
                pages.Dispose();

                return null;
            }

            var granted = SecretProtection.SystemPages | SecretProtection.GuardPages;

            if (pages._locked)
            {
                granted |= SecretProtection.LockedInMemory;
            }

            if (OperatingSystem.IsLinux() && UnsafeNativeMethods.MAdvise(pages._data, dataSize, UnsafeNativeMethods.MADV_DONTDUMP) == 0)
            {
                granted |= SecretProtection.ExcludedFromCoreDump;
            }

            // with the pages, so that no caller can pair the pages of one secret with the protection of another
            pages.Granted = granted;

            return pages;
        }

        public bool SetAccess(PageAccess access)
        {
            if (OperatingSystem.IsWindows())
            {
                var protect = access switch
                {
                    PageAccess.None => UnsafeNativeMethods.PAGE_NOACCESS,
                    PageAccess.Read => UnsafeNativeMethods.PAGE_READONLY,
                    _ => UnsafeNativeMethods.PAGE_READWRITE,
                };

                return UnsafeNativeMethods.VirtualProtect(_data, _dataSize, protect, out _);
            }

            var prot = access switch
            {
                PageAccess.None => UnsafeNativeMethods.PROT_NONE,
                PageAccess.Read => UnsafeNativeMethods.PROT_READ,
                _ => UnsafeNativeMethods.PROT_READ | UnsafeNativeMethods.PROT_WRITE,
            };

            return UnsafeNativeMethods.MProtect(_data, _dataSize, prot) == 0;
        }

        /// <summary>
        /// Asks the system to keep the data pages in physical memory. The pages must have access: a page without
        /// access cannot be locked (<c>VirtualLock</c> fails with error 998, <c>mlock</c> with <c>ENOMEM</c>).
        /// </summary>
        public bool Lock()
        {
            _locked = OperatingSystem.IsWindows()
                ? UnsafeNativeMethods.VirtualLock(_data, _dataSize)
                : UnsafeNativeMethods.MLock(_data, _dataSize) == 0;

            return _locked;
        }

        /// <summary>Gives the lock back. After this call the pages are not locked, whatever the system did before.</summary>
        public void Unlock()
        {
            if (!_locked)
            {
                return;
            }

            _locked = false;

            if (OperatingSystem.IsWindows())
            {
                _ = UnsafeNativeMethods.VirtualUnlock(_data, _dataSize);
            }
            else
            {
                _ = UnsafeNativeMethods.MUnlock(_data, _dataSize);
            }
        }

        protected override bool ReleaseHandle()
        {
            // Without write access there is no wipe; the pages go back to the system in both cases, and the system
            // gives no page to another process before it fills the page with zeros.
            if (SetAccess(PageAccess.ReadWrite))
            {
                CryptographicOperations.ZeroMemory(Bytes);
                Observer?.Invoke(_secret, _length);
            }

            Unlock();

            return OperatingSystem.IsWindows()
                ? UnsafeNativeMethods.VirtualFree(handle, 0, UnsafeNativeMethods.MEM_RELEASE)
                : UnsafeNativeMethods.MUnmap(handle, _totalSize) == 0;
        }

        // Reserves everything without access, then gives write access to the data pages only. The lock comes after
        // that, because a page without access cannot be locked.
        private bool Map(nuint pageSize)
        {
            if (OperatingSystem.IsWindows())
            {
                var reserved = UnsafeNativeMethods.VirtualAlloc(0, _totalSize, UnsafeNativeMethods.MEM_RESERVE, UnsafeNativeMethods.PAGE_NOACCESS);

                if (reserved == 0)
                {
                    return false;
                }

                SetHandle(reserved);
                Place(reserved, pageSize);

                if (UnsafeNativeMethods.VirtualAlloc(_data, _dataSize, UnsafeNativeMethods.MEM_COMMIT, UnsafeNativeMethods.PAGE_READWRITE) == 0)
                {
                    // Nothing is committed: there is nothing to wipe, and ReleaseHandle frees the reservation.
                    return false;
                }

                _ = Lock();

                return true;
            }

            var flags = UnsafeNativeMethods.MAP_PRIVATE | (OperatingSystem.IsMacOS() ? UnsafeNativeMethods.MAP_ANON_MACOS : UnsafeNativeMethods.MAP_ANONYMOUS_LINUX);
            var mapped = UnsafeNativeMethods.MMap(0, _totalSize, UnsafeNativeMethods.PROT_NONE, flags, -1, 0);

            if (mapped == UnsafeNativeMethods.MAP_FAILED)
            {
                return false;
            }

            SetHandle(mapped);
            Place(mapped, pageSize);

            if (UnsafeNativeMethods.MProtect(_data, _dataSize, UnsafeNativeMethods.PROT_READ | UnsafeNativeMethods.PROT_WRITE) != 0)
            {
                return false;
            }

            _ = Lock();

            return true;
        }

        private void Place(nint reserved, nuint pageSize)
        {
            _data = reserved + (nint)pageSize;
            _secret = _data + (nint)_dataSize - _length;
        }
    }
}
