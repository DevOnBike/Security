using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The secret buffers that the library allocated in one flow of execution, from <see cref="Start"/> to
    /// <see cref="Dispose"/>. The library reports each buffer through <see cref="SecretBytes.Observer"/>; a ledger
    /// keeps only those of its own flow, so tests that run at the same time do not see the buffers of each other.
    /// </summary>
    internal sealed class SecretBufferLedger : IDisposable
    {
        private static readonly AsyncLocal<SecretBufferLedger> Current = new();

        private readonly List<byte[]> _buffers = [];

        static SecretBufferLedger()
        {
            SecretBytes.Observer = static buffer => Current.Value?.Add(buffer);
        }

        private SecretBufferLedger()
        {
        }

        public static SecretBufferLedger Start()
        {
            var ledger = new SecretBufferLedger();

            Current.Value = ledger;

            return ledger;
        }

        /// <summary>
        /// When set, the next allocation of this flow fails with this exception, at the moment the library reports the
        /// buffer. Only this flow is affected: the field of the library that all tests share is never changed.
        /// </summary>
        public Exception FailTheNextAllocationWith { get; set; }

        /// <summary>The buffers of this flow so far, in the order of their allocation.</summary>
        public IReadOnlyList<byte[]> Buffers
        {
            get
            {
                lock (_buffers)
                {
                    return _buffers.ToArray();
                }
            }
        }

        /// <summary>
        /// The buffers that still hold a byte that is not zero, without those in <paramref name="givenToTheCaller"/>
        /// (compared as objects, not by content).
        /// </summary>
        public IReadOnlyList<byte[]> NotWiped(params byte[][] givenToTheCaller)
        {
            return Buffers
                .Where(buffer => !givenToTheCaller.Any(given => ReferenceEquals(given, buffer)))
                .Where(buffer => buffer.AsSpan().ContainsAnyExcept((byte)0))
                .ToArray();
        }

        public void Dispose()
        {
            Current.Value = null;
        }

        private void Add(byte[] buffer)
        {
            lock (_buffers)
            {
                _buffers.Add(buffer);
            }

            if (FailTheNextAllocationWith is { } failure)
            {
                FailTheNextAllocationWith = null;

                throw failure;
            }
        }
    }
}
