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
        private readonly Action<Func<bool>> _holds;

        /// <param name="holds">
        /// Gets a call when a read begins to wait, with a function that says whether the reader was stopped since then.
        /// </param>
        public StallingStream(Action<Func<bool>> holds)
        {
            _holds = holds;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            _holds(() => _disposed.IsSet);

            if (_disposed.Wait(SafetyNet))
            {
                throw new ObjectDisposedException(nameof(StallingStream));
            }

            return 0;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _holds(() => _disposed.IsSet || cancellationToken.IsCancellationRequested);

            try
            {
                await Task.Delay(SafetyNet, cancellationToken);
            }
            catch (OperationCanceledException) when (_disposed.IsSet)
            {
                throw new ObjectDisposedException(nameof(StallingStream));
            }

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
