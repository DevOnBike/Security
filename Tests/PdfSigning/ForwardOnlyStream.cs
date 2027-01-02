namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Gives its bytes once, front to back, and cannot tell its length (a network stream).</summary>
    internal sealed class ForwardOnlyStream(byte[] content, bool claimsToSeek = false) : Stream
    {
        private int _position;

        public override bool CanRead => true;

        // with claimsToSeek it says it can seek, and then cannot tell its length
        public override bool CanSeek => claimsToSeek;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            // short reads, as a socket gives them
            var take = Math.Min(Math.Min(count, 1000), content.Length - _position);

            Array.Copy(content, _position, buffer, offset, take);
            _position += take;

            return take;
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
