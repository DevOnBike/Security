using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Signing from and to streams and files without holding the document in memory.</summary>
    public sealed partial class StreamingSigningTests
    {
        private static readonly DateTimeOffset FixedTime = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        public static TheoryData<IPdfSigner> Signers() => new() { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() };

        private static PdfSigningOptions Options() => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = FixedTime,
            Reason = "Streaming"
        };

        public static IEnumerable<object[]> Documents()
        {
            yield return ["classic", TestPdf.Create()];
            yield return ["xref-stream", TestPdf.CreateWithXrefStream()];
            yield return ["object-stream", TestPdf.CreateWithXrefStream(compressed: true, objectStream: true)];
            yield return ["hybrid", TestPdf.CreateHybrid()];
            yield return ["nested-pages", TestPdf.CreateNestedPages()];
            yield return ["acroform", TestPdf.Create("", "/AcroForm << /Fields [] >>")];
        }

        public static IEnumerable<object[]> DocumentsWithSigners()
        {
            foreach (var document in Documents())
            {
                yield return [document[0], document[1], new MicrosoftPdfSigner()];
                yield return [document[0], document[1], new BouncyCastlePdfSigner()];
            }
        }

        [Theory]
        [MemberData(nameof(DocumentsWithSigners))]
        public void Sign_Stream_Should_ProduceTheSameDocumentAsTheArrayOverload(string name, byte[] pdf, IPdfSigner signer)
        {
            var expected = signer.Sign(pdf, Options());

            foreach (var seekable in new[] { true, false })
            {
                using var output = new MemoryStream();

                signer.Sign(seekable ? new MemoryStream(pdf) : new ForwardOnlyReadStream(pdf), output, Options());

                Assert.True(Mask(expected) == Mask(output.ToArray()), $"{name}, seekable input: {seekable}");
                Assert.True(new MicrosoftPdfSignatureValidator().Validate(output.ToArray()).Single().IsValid, name);
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_NotNeedSeekableOutput(IPdfSigner signer)
        {
            var pdf = TestPdf.Create();
            using var sink = new ForwardOnlyWriteStream();

            signer.Sign(new MemoryStream(pdf), sink, Options());

            Assert.True(new MicrosoftPdfSignatureValidator().Validate(sink.ToArray()).Single().IsValid);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public async Task SignAsync_Stream_Should_ProduceTheSameDocument(IPdfSigner signer)
        {
            var pdf = TestPdf.CreateWithXrefStream();

            foreach (var input in new Stream[] { new MemoryStream(pdf), new ForwardOnlyReadStream(pdf) })
            {
                using var output = new MemoryStream();

                await signer.SignAsync(input, output, Options());

                Assert.Equal(Mask(signer.Sign(pdf, Options())), Mask(output.ToArray()));
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_ReadTheDocumentFromTheCurrentPosition(IPdfSigner signer)
        {
            var pdf = TestPdf.Create();
            using var input = new MemoryStream([.. "JUNK"u8.ToArray(), .. pdf]) { Position = 4 };
            using var output = new MemoryStream();

            signer.Sign(input, output, Options());

            Assert.Equal(Mask(signer.Sign(pdf, Options())), Mask(output.ToArray()));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Path_Should_SignInPlace_AndLeaveNoTemporaryFiles(IPdfSigner signer)
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-stream-");

            try
            {
                var path = Path.Combine(directory.FullName, "doc.pdf");
                var original = TestPdf.Create();

                File.WriteAllBytes(path, original);

                signer.Sign(path, path, Options());

                var signed = File.ReadAllBytes(path);

                Assert.Equal(original, signed[..original.Length]);
                Assert.True(new MicrosoftPdfSignatureValidator().Validate(signed).Single().IsValid);
                Assert.Equal([path], Directory.GetFiles(directory.FullName));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public async Task SignAsync_Path_Should_SignInPlace(IPdfSigner signer)
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-stream-");

            try
            {
                var path = Path.Combine(directory.FullName, "doc.pdf");

                File.WriteAllBytes(path, TestPdf.Create());

                await signer.SignAsync(path, path, Options());

                Assert.True(new MicrosoftPdfSignatureValidator().Validate(File.ReadAllBytes(path)).Single().IsValid);
                Assert.Single(Directory.GetFiles(directory.FullName));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Path_Should_LeaveTheOriginalAlone_WhenSigningFails(IPdfSigner signer)
        {
            var directory = Directory.CreateTempSubdirectory("heimdall-stream-");

            try
            {
                var path = Path.Combine(directory.FullName, "not-a.pdf");

                File.WriteAllText(path, "this is not a pdf, it only pretends to be");

                Assert.Throws<FormatException>(() => signer.Sign(path, path, Options()));
                Assert.Equal("this is not a pdf, it only pretends to be", File.ReadAllText(path));
                Assert.Equal([path], Directory.GetFiles(directory.FullName));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public async Task SignAsync_Should_HonourCancellation(IPdfSigner signer)
        {
            using var cancelled = new CancellationTokenSource();

            cancelled.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                signer.SignAsync(new MemoryStream(TestPdf.Create()), new MemoryStream(), Options(), cancelled.Token));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Should_RejectEmptyInput(IPdfSigner signer)
        {
            Assert.Throws<FormatException>(() => signer.Sign(new MemoryStream(), new MemoryStream(), Options()));
            Assert.Throws<FormatException>(() => signer.Sign([], Options()));
        }

        /// <summary>
        /// The point of the feature: a document far larger than anything the signer may allocate is signed from file to file
        /// with the managed allocation of the signing thread staying small, and the signature covers the right bytes.
        /// </summary>
        [Theory]
        [MemberData(nameof(Signers))]
        public void Sign_Path_Should_NotAllocateInProportionToTheDocument(IPdfSigner signer)
        {
            const int megabytes = 96;

            var directory = Directory.CreateTempSubdirectory("heimdall-big-");

            try
            {
                var input = Path.Combine(directory.FullName, "big.pdf");
                var output = Path.Combine(directory.FullName, "big.signed.pdf");

                WriteBigPdf(input, megabytes);

                signer.Sign(input, output, Options()); // warm up the JIT and caches on a throw-away copy
                File.Delete(output);

                var before = GC.GetAllocatedBytesForCurrentThread();

                signer.Sign(input, output, Options());

                var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

                Assert.True(allocated < 24L * 1024 * 1024, $"allocated {allocated / 1024 / 1024} MB while signing a {megabytes} MB document");

                // original bytes untouched, and the signature's digest is the digest of the signed ranges
                Assert.True(new FileInfo(output).Length > new FileInfo(input).Length);
                Assert.True(StartsWith(output, input));
                Assert.Equal(DigestOfSignedRanges(output), MessageDigestOf(output));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        /// <summary>A valid PDF whose single page has a stream of <paramref name="megabytes"/> MB of filler.</summary>
        private static void WriteBigPdf(string path, int megabytes)
        {
            using var file = new FileStream(path, FileMode.Create, FileAccess.Write);
            var offsets = new List<long>();

            void Write(string text) => file.Write(Encoding.Latin1.GetBytes(text));

            void Object(string body)
            {
                offsets.Add(file.Length);
                Write($"{offsets.Count} 0 obj\n{body}\nendobj\n");
            }

            Write("%PDF-1.7\n");
            Object("<< /Type /Catalog /Pages 2 0 R >>");
            Object("<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>");

            var length = (long)megabytes * 1024 * 1024;

            offsets.Add(file.Length);
            Write($"4 0 obj\n<< /Length {length} >>\nstream\n");

            var chunk = new byte[1024 * 1024];

            new Random(42).NextBytes(chunk);

            for (var i = 0; i < megabytes; i++)
            {
                file.Write(chunk);
            }

            Write("\nendstream\nendobj\n");

            var xref = file.Length;

            Write("xref\n0 5\n0000000000 65535 f \n");

            foreach (var offset in offsets)
            {
                Write($"{offset:D10} 00000 n \n");
            }

            Write($"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        }

        private static bool StartsWith(string signedPath, string originalPath)
        {
            using var signed = File.OpenRead(signedPath);
            using var original = File.OpenRead(originalPath);

            var a = new byte[1 << 20];
            var b = new byte[1 << 20];
            int read;

            while ((read = original.Read(a, 0, a.Length)) > 0)
            {
                signed.ReadExactly(b, 0, read);

                if (!a.AsSpan(0, read).SequenceEqual(b.AsSpan(0, read)))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>Reads the signature's own <c>/ByteRange</c> from the tail of the file and hashes those ranges in chunks.</summary>
        private static byte[] DigestOfSignedRanges(string path)
        {
            var (first, secondStart, secondLength) = ReadByteRange(path);

            using var file = File.OpenRead(path);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            Append(file, hash, 0, first);
            Append(file, hash, secondStart, secondLength);

            return hash.GetHashAndReset();
        }

        private static void Append(FileStream file, IncrementalHash hash, long start, long length)
        {
            var buffer = new byte[1 << 20];

            file.Position = start;

            while (length > 0)
            {
                var read = file.Read(buffer, 0, (int)Math.Min(buffer.Length, length));

                hash.AppendData(buffer, 0, read);
                length -= read;
            }
        }

        private static byte[] MessageDigestOf(string path)
        {
            var (first, secondStart, _) = ReadByteRange(path);

            using var file = File.OpenRead(path);

            file.Position = first + 1;

            var hex = new byte[secondStart - first - 2];

            file.ReadExactly(hex);

            var padded = Convert.FromHexString(Encoding.ASCII.GetString(hex));

            System.Formats.Asn1.AsnDecoder.ReadEncodedValue(padded, System.Formats.Asn1.AsnEncodingRules.BER, out _, out _, out var length);

            var cms = new SignedCms();

            cms.Decode(padded[..length]);

            return cms.SignerInfos[0].SignedAttributes
                .Cast<CryptographicAttributeObject>()
                .Single(a => a.Oid.Value == "1.2.840.113549.1.9.4")
                .Values[0].RawData[2..]; // strip the OCTET STRING header (tag + 1-byte length)
        }

        private static (long First, long SecondStart, long SecondLength) ReadByteRange(string path)
        {
            // the signature is the last thing in the file: its /ByteRange is in the final ~40 KB
            using var file = File.OpenRead(path);

            var tailLength = (int)Math.Min(file.Length, 80_000);

            file.Position = file.Length - tailLength;

            var tail = new byte[tailLength];

            file.ReadExactly(tail);

            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(tail));

            Assert.True(match.Success);

            return (long.Parse(match.Groups[1].Value), long.Parse(match.Groups[2].Value), long.Parse(match.Groups[3].Value));
        }

        private static string Mask(byte[] pdf) => ContentsRegex().Replace(Encoding.Latin1.GetString(pdf), "/Contents <>");

        [GeneratedRegex(@"/Contents <[0-9A-F]+>")]
        private static partial Regex ContentsRegex();

        [GeneratedRegex(@"/ByteRange \[0 (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();

        /// <summary>A readable stream that cannot seek or report its length, like a network or pipe stream.</summary>
        private sealed class ForwardOnlyReadStream(byte[] data) : Stream
        {
            private readonly MemoryStream _inner = new(data);

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        /// <summary>A writable stream that cannot seek, read back or report its length.</summary>
        private sealed class ForwardOnlyWriteStream : Stream
        {
            private readonly MemoryStream _inner = new();

            public byte[] ToArray() => _inner.ToArray();

            public override bool CanRead => false;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();
        }
    }
}
