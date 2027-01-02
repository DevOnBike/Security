using System.Security.Cryptography;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    public sealed class PdfBytesTests
    {
        private static byte[] Data(int length)
        {
            var data = new byte[length];

            new Random(7).NextBytes(data);

            return data;
        }

        [Fact]
        public void StreamBacked_Should_ReadTheSameBytesAsTheArray()
        {
            var data = Data(5 * 1024 * 1024 + 123); // far more than the 64 cached pages of 64 KB, to force eviction
            var array = new PdfBytes(data);
            var stream = new PdfBytes(new MemoryStream(data), 0, data.Length);
            var random = new Random(1);

            for (var i = 0; i < 20000; i++)
            {
                var index = random.Next(data.Length);

                Assert.Equal(array[index], stream[index]);
            }

            Assert.Equal(array[0], stream[0]);
            Assert.Equal(array[data.Length - 1], stream[data.Length - 1]);
            Assert.Throws<MalformedPdfException>(() => stream[data.Length]);
            Assert.Throws<MalformedPdfException>(() => array[data.Length]);
            Assert.Throws<MalformedPdfException>(() => stream[-1]);
        }

        [Fact]
        public void StreamBacked_Should_HonourTheOrigin()
        {
            var data = Data(1000);
            var padded = new byte[1100];

            data.CopyTo(padded, 100);

            var stream = new PdfBytes(new MemoryStream(padded), 100, data.Length);

            Assert.Equal(1000, stream.Length);
            Assert.Equal(data[0], stream[0]);
            Assert.Equal(data[999], stream[999]);
            Assert.Equal(data[10..20], stream.ToArray(10, 10));
        }

        [Theory]
        [InlineData(65536 - 4)]   // match straddles a page boundary
        [InlineData(65536 - 1)]
        [InlineData(65536)]
        [InlineData(3 * 65536 + 17)]
        [InlineData(5)]
        public void IndexOf_Should_FindMatchesAcrossPageBoundaries(int position)
        {
            var data = new byte[4 * 65536];
            var needle = "endstream"u8.ToArray();

            needle.CopyTo(data, position);

            foreach (var bytes in new[] { new PdfBytes(data), new PdfBytes(new MemoryStream(data), 0, data.Length) })
            {
                Assert.Equal(position, bytes.IndexOf(needle, 0));
                Assert.Equal(position, bytes.IndexOf(needle, Math.Max(0, position - 3)));
                Assert.Equal(-1, bytes.IndexOf(needle, position + 1));
            }
        }

        [Fact]
        public void IndexOf_Should_ReturnMinusOne_WhenAbsent()
        {
            var data = Data(200_000);

            Assert.Equal(-1, new PdfBytes(new MemoryStream(data), 0, data.Length).IndexOf("%%EOF-not-here"u8, 0));
        }

        [Fact]
        public void CopyTo_Should_WriteEverythingAndFeedTheHash()
        {
            var data = Data(300_000);

            foreach (var bytes in new[] { new PdfBytes(data), new PdfBytes(new MemoryStream(data), 0, data.Length) })
            {
                using var sink = new MemoryStream();
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

                bytes.CopyTo(sink, hash);

                Assert.Equal(data, sink.ToArray());
                Assert.Equal(SHA256.HashData(data), hash.GetHashAndReset());
            }
        }

        [Fact]
        public async Task CopyToAsync_Should_WriteEverythingAndFeedTheHash()
        {
            var data = Data(300_000);
            var bytes = new PdfBytes(new MemoryStream(data), 0, data.Length);

            using var sink = new MemoryStream();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            await bytes.CopyToAsync(sink, hash, CancellationToken.None);

            Assert.Equal(data, sink.ToArray());
            Assert.Equal(SHA256.HashData(data), hash.GetHashAndReset());
        }

        // a caller can leave a stream behind its end; then nothing is left to read, and no length is negative
        [Theory]
        [InlineData(1)]
        [InlineData(200_000)]
        public void AStreamThatIsBehindItsEnd_Should_BeEmpty(int behind)
        {
            using var input = new MemoryStream(TestPdf.Create());

            input.Position = input.Length + behind;

            Assert.Equal(0, new PdfBytes(input, input.Position, input.Length - input.Position).Length);
            Assert.Throws<MalformedPdfException>(() => new MicrosoftPdfSigner().Sign(input, new MemoryStream(), new PdfSigningOptions { Certificate = TestCertificates.Rsa }));
        }

        [Fact]
        public void Constructor_Should_RejectUnusableStreams()
        {
            Assert.Throws<ArgumentException>(() => new PdfBytes(new NonSeekableMemoryStream(), 0, 10));
            Assert.Throws<UnsupportedPdfException>(() => new PdfBytes(new MemoryStream(), 0, (long)int.MaxValue + 1));
        }

        // a length between the two limits made the number of pages negative, and the caller got an OverflowException
        [Theory]
        [InlineData(PdfBytes.MaxStreamLength + 1)]
        [InlineData(int.MaxValue - 1)]
        [InlineData(int.MaxValue)]
        public void Constructor_Should_RefuseALength_WhosePagesDoNotFit(int length)
        {
            Assert.Throws<UnsupportedPdfException>(() => new PdfBytes(new VirtualPdfStream(length, 0), 0, length));
        }

        [Fact]
        public void TheLongestStream_Should_BeReadToItsLastByte()
        {
            var bytes = new PdfBytes(new VirtualPdfStream(PdfBytes.MaxStreamLength, 0), 0, PdfBytes.MaxStreamLength);

            Assert.Equal((byte)'%', bytes[0]);
            Assert.Equal((byte)'\n', bytes[bytes.Length - 1]);
            Assert.Equal(bytes.Length - 6, bytes.IndexOf("%%EOF"u8, bytes.Length - 100));
            Assert.Throws<MalformedPdfException>(() => bytes[bytes.Length]);
        }
    }
}
