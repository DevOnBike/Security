using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The wipes of secret pages in one flow of execution. The library reports each secret after its wipe and before
    /// its pages go back (<see cref="SecretPages.Observer"/>); the observer reads the bytes at that moment. A release
    /// by the finalizer has no flow, so every release is also kept by its address.
    /// </summary>
    internal sealed class SecretPagesLedger : IDisposable
    {
        private static readonly AsyncLocal<SecretPagesLedger> Current = new();
        private static readonly ConcurrentDictionary<nint, bool> ByAddress = new();

        private readonly List<(nint Address, int Length, bool Zeros)> _released = [];

        static SecretPagesLedger()
        {
            SecretPages.Observer = static (address, length) =>
            {
                var bytes = new byte[length];

                Marshal.Copy(address, bytes, 0, length);

                var zeros = !bytes.AsSpan().ContainsAnyExcept((byte)0);

                ByAddress[address] = zeros;

                if (Current.Value is { } ledger)
                {
                    lock (ledger._released)
                    {
                        ledger._released.Add((address, length, zeros));
                    }
                }
            };
        }

        private SecretPagesLedger()
        {
        }

        public static SecretPagesLedger Start()
        {
            var ledger = new SecretPagesLedger();

            Current.Value = ledger;

            return ledger;
        }

        /// <summary>The secrets of this flow whose pages went back, in that order, with what they held at that moment.</summary>
        public IReadOnlyList<(nint Address, int Length, bool Zeros)> Released
        {
            get
            {
                lock (_released)
                {
                    return _released.ToArray();
                }
            }
        }

        /// <summary>Forgets an earlier release at this address. Call it while a secret is at the address: nobody else can release there.</summary>
        public static void Forget(nint address) => ByAddress.TryRemove(address, out _);

        /// <summary>Null: no secret was released at this address since <see cref="Forget"/>. Else: did it hold zeros.</summary>
        public static bool? ReleasedWithZeros(nint address) => ByAddress.TryGetValue(address, out var zeros) ? zeros : null;

        public void Dispose()
        {
            Current.Value = null;
        }
    }
}
