namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// A response body that never sends a byte: a read blocks until the stream is disposed or the read is cancelled.
    /// So that a client without a deadline makes a test fail and not hang, a read gives up after
    /// <see cref="SafetyNet"/> and reports the end of the stream.
    /// </summary>
    public sealed class StallingStream : Stream
    {
        public static readonly TimeSpan SafetyNet = TimeSpan.FromSeconds(20);

        private readonly ManualResetEventSlim _disposed = new(false);

        /// <summary>True when a read ran into <see cref="SafetyNet"/>: nobody stopped it.</summary>
        public bool GaveUp { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_disposed.Wait(SafetyNet))
            {
                throw new ObjectDisposedException(nameof(StallingStream));
            }

            GaveUp = true;

            return 0;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                await Task.Delay(SafetyNet, cancellationToken);
            }
            catch (OperationCanceledException) when (_disposed.IsSet)
            {
                throw new ObjectDisposedException(nameof(StallingStream));
            }

            GaveUp = true;

            return 0;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        protected override void Dispose(bool disposing)
        {
            _disposed.Set();
            base.Dispose(disposing);
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
