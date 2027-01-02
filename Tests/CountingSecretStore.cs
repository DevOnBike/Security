using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A store that counts what its owner does with it, so a defect of the reader count of <see cref="ProtectedSecret"/>
    /// is a failed assertion. With real pages the same defect is a read of closed or freed memory, which stops the test
    /// process.
    /// </summary>
    internal sealed class CountingSecretStore : SecretStore
    {
        private readonly byte[] _bytes;
        private volatile bool _open;
        private int _opened;
        private int _closed;
        private int _disposed;
        private int _readsOfAClosedStore;

        public CountingSecretStore(byte[] bytes)
        {
            _bytes = bytes;
        }

        public int Opened => _opened;

        public int Closed => _closed;

        public int Disposed => _disposed;

        /// <summary>How often the owner took the bytes while the store was closed or disposed.</summary>
        public int ReadsOfAClosedStore => _readsOfAClosedStore;

        /// <summary>Open, and not disposed: what a reader requires for the whole time of its read.</summary>
        public bool IsOpen => _open && Volatile.Read(ref _disposed) == 0;

        /// <summary>When set, the next <see cref="Open"/> fails with this exception, as a system that refuses.</summary>
        public Exception FailTheNextOpenWith { get; set; }

        public override SecretProtection Protection => SecretProtection.None;

        public override Span<byte> Bytes
        {
            get
            {
                if (!IsOpen)
                {
                    Interlocked.Increment(ref _readsOfAClosedStore);
                }

                return _bytes;
            }
        }

        public override void Seal(bool noAccessAtRest)
        {
        }

        public override void Open()
        {
            if (FailTheNextOpenWith is { } failure)
            {
                FailTheNextOpenWith = null;

                throw failure;
            }

            Interlocked.Increment(ref _opened);
            _open = true;
        }

        public override void Close()
        {
            Interlocked.Increment(ref _closed);
            _open = false;
        }

        public override void Dispose()
        {
            Interlocked.Increment(ref _disposed);
            _open = false;
        }
    }
}
