using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Documents that make the parser do much more work than their size says: they read the same bytes many times, decode one
    /// stream for each reference, or fill the memory from a few kilobytes. Each of their objects is within every limit of
    /// one object. The parser has one budget of work for a document (<see cref="PdfReadBudget"/>). The tests count bytes and do
    /// not measure time.
    /// </summary>
    public sealed class PdfReadBudgetTests
    {
        private const int Fields = 2000;
        private const int Padding = 400_000;

        private static IPdfSignatureValidator[] Validators() => [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

        private static IPdfSigner[] Signers() => [new MicrosoftPdfSigner(), new BouncyCastlePdfSigner()];

        private static byte[] Latin1(string text) => Encoding.Latin1.GetBytes(text);

        private static string References(int first, int count) => string.Join(' ', Enumerable.Range(first, count).Select(i => $"{i} 0 R"));

        private static byte[] WithFields(int count, params string[] objects) =>
            TestPdf.Create(catalogExtras: $"/AcroForm << /Fields [{References(5, count)}] >>", extraObjects: objects);

        private static PdfSigningOptions Options => new() { Certificate = TestCertificates.Rsa };

        private static void AssertRefused(byte[] pdf, string reason = "many times")
        {
            foreach (var validator in Validators())
            {
                Assert.Contains(reason, Assert.Throws<MalformedPdfException>(() => validator.Validate(pdf)).Message, StringComparison.Ordinal);
            }

            foreach (var signer in Signers())
            {
                Assert.Contains(reason, Assert.Throws<MalformedPdfException>(() => signer.Sign(pdf, Options)).Message, StringComparison.Ordinal);
            }
        }

        private static long AllocatedBytes(Action action)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();

            action();

            return GC.GetAllocatedBytesForCurrentThread() - before;
        }

        /// <summary>The start of a decoded object stream, and spaces up to <paramref name="length"/> bytes.</summary>
        private static byte[] Padded(string start, int length)
        {
            var decoded = new byte[length];

            Array.Fill(decoded, (byte)' ');
            Latin1(start).CopyTo(decoded, 0);

            return decoded;
        }

        /// <summary>
        /// A document whose form fields 10, 11, ... are in the given object streams in turn (field 10 in the first stream).
        /// <paramref name="count"/> and <paramref name="first"/> are the <c>/N</c> and the <c>/First</c> of each stream.
        /// </summary>
        private static byte[] WithFieldsInObjectStreams(int fields, int count, int first, params byte[][] decoded) =>
            WithObjectStreams("/FlateDecode", "", fields, count, first, decoded);

        private static byte[] WithObjectStreams(string filter, string pageExtras, int fields, int count, int first, params byte[][] decoded)
        {
            const int firstStream = 4;
            const int firstField = 10;

            using var file = new MemoryStream();
            using var rows = new MemoryStream();

            void Write(string text) => file.Write(Latin1(text));

            void Row(int kind, long second)
            {
                rows.Write([(byte)kind, (byte)(second >> 24), (byte)(second >> 16), (byte)(second >> 8), (byte)second]);
            }

            void Object(int number, string dictionary, byte[] stream = null)
            {
                Row(1, file.Length);
                Write($"{number} 0 obj\n{dictionary}\n");

                if (stream is not null)
                {
                    Write("stream\n");
                    file.Write(stream);
                    Write("\nendstream\n");
                }

                Write("endobj\n");
            }

            Write("%PDF-1.7\n");
            Row(0, 0);
            Object(1, $"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [{References(firstField, fields)}] >> >>");
            Object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object(3, $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] {pageExtras} >>");

            for (var i = 0; i < decoded.Length; i++)
            {
                var packed = Deflate(decoded[i]);

                Object(firstStream + i, $"<< /Type /ObjStm /N {count} /First {first} /Filter {filter} /Length {packed.Length} >>", packed);
            }

            for (var number = firstStream + decoded.Length; number < firstField; number++)
            {
                Row(0, 0);
            }

            for (var i = 0; i < fields; i++)
            {
                Row(2, firstStream + i % decoded.Length);
            }

            var xref = file.Length;

            Write($"{firstField + fields} 0 obj\n<< /Type /XRef /Size {firstField + fields} /W [1 4 0] /Root 1 0 R /Length {rows.Length} >>\nstream\n");
            file.Write(rows.ToArray());
            Write($"\nendstream\nendobj\nstartxref\n{xref}\n%%EOF\n");

            return file.ToArray();
        }

        /// <summary>
        /// Object streams 4, 5, ... whose headers follow one another as comments in the dictionary of the one before. They share
        /// one dictionary and <paramref name="length"/> bytes that do not inflate. Each has one field of the form.
        /// </summary>
        private static byte[] WithObjectStreamsOverOneAnother(int streams, int length)
        {
            var file = new StringBuilder("%PDF-1.7\n");
            var rows = new StringBuilder();

            void Row(int kind, int second)
            {
                rows.Append((char)kind).Append((char)(second >> 24)).Append((char)((second >> 16) & 0xFF)).Append((char)((second >> 8) & 0xFF)).Append((char)(second & 0xFF));
            }

            void Object(int number, string dictionary)
            {
                Row(1, file.Length);
                file.Append($"{number} 0 obj\n{dictionary}\nendobj\n");
            }

            Row(0, 0);
            Object(1, $"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [{References(4 + streams, streams)}] >> >>");
            Object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>");

            for (var i = 0; i < streams; i++)
            {
                Row(1, file.Length);
                file.Append($"{4 + i} 0 obj <<%");
            }

            file.Append($"\n/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {length} >>\nstream\n").Append('A', length).Append("\nendstream\nendobj\n");

            for (var i = 0; i < streams; i++)
            {
                Row(2, 4 + i);
            }

            var size = 4 + 2 * streams;
            var xref = file.Length;

            file.Append($"{size} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 0] /Root 1 0 R /Length {rows.Length} >>\nstream\n").Append(rows)
                .Append($"\nendstream\nendobj\nstartxref\n{xref}\n%%EOF\n");

            return Latin1(file.ToString());
        }

        private static byte[] Deflate(byte[] data)
        {
            using var output = new MemoryStream();

            using (var zlib = new ZLibStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                zlib.Write(data);
            }

            return output.ToArray();
        }

        // each field opens a string that nothing closes, so each one is read to the end of the file
        [Theory]
        [InlineData("(")]
        [InlineData("<")]
        public void Fields_WhoseStringsNeverClose_Should_BeRefused(string opening)
        {
            AssertRefused(WithFields(Fields, [.. Enumerable.Repeat($"<< /X {opening}", Fields), $"[ {new string('A', Padding)} ]"]));
        }

        public static TheoryData<string, string> LongValues() => new()
        {
            { "number", new string('1', Padding) },
            { "short numbers", string.Concat(Enumerable.Repeat("1 ", Padding / 2)) },
            { "string", $"({new string('A', Padding)})" },
            { "hex string", $"<{new string('A', Padding)}>" },
            { "name", "/" + new string('A', Padding) },
            { "white space", new string(' ', Padding) },
            { "comment", $"%{new string('A', Padding)}\n" },
            { "empty names", new string('/', Padding) },
            { "empty arrays", string.Concat(Enumerable.Repeat("[]", Padding / 2)) },
            { "empty dictionaries", string.Concat(Enumerable.Repeat("<<>>", Padding / 4)) },
            { "empty strings", string.Concat(Enumerable.Repeat("()", Padding / 2)) },
            { "empty hex strings", string.Concat(Enumerable.Repeat("<>", Padding / 2)) }
        };

        // each field names the same array of kids, which is no field itself and was read again for each of them
        [Theory]
        [MemberData(nameof(LongValues))]
        public void Fields_ThatShareOneLargeArray_Should_BeRefused(string name, string value)
        {
            var kids = $"{5 + Fields} 0 R";

            var pdf = WithFields(Fields, [.. Enumerable.Repeat($"<< /FT /Tx /Kids {kids} >>", Fields), $"[{value}]"]);

            // one parser serves both validators and both signers; the other tests of this class run all four
            var refused = Record.Exception(() => new MicrosoftPdfSignatureValidator().Validate(pdf));

            Assert.True(refused is MalformedPdfException && refused.Message.Contains("many times", StringComparison.Ordinal), $"{name}: {refused}");
        }

        // the same in a decoded stream: it has no budget of its own
        [Fact]
        public void Fields_ThatShareOneLargeArray_InAnObjectStream_Should_BeRefused()
        {
            var array = 10 + Fields;
            var header = new StringBuilder();
            var content = new StringBuilder();

            for (var i = 0; i < Fields; i++)
            {
                header.Append(10 + i).Append(' ').Append(content.Length).Append(' ');
                content.Append("<< /Kids ").Append(array).Append(" 0 R >> ");
            }

            header.Append(array).Append(' ').Append(content.Length).Append(' ');
            content.Append('[').Append('1', Padding).Append(']');

            AssertRefused(WithFieldsInObjectStreams(Fields + 1, Fields + 1, header.Length, Latin1(header.ToString() + content)));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ASearchThroughTheDocument_Should_CountAsRead(bool overAStream)
        {
            var document = Padded(string.Empty, Padding);
            var bytes = overAStream ? new PdfBytes(new MemoryStream(document), 0, document.Length) : new PdfBytes(document);

            Assert.Throws<MalformedPdfException>(() =>
            {
                for (var i = 0; i < Fields; i++)
                {
                    Assert.Equal(-1, bytes.IndexOf("endstream"u8, 0));
                }
            });
        }

        // each kid repeats the name of its parent in its full name
        [Fact]
        public void Fields_ThatRepeatALongNameOfTheirParent_Should_BeRefused()
        {
            var parent = $"<< /T ({new string('n', Padding)}) /Kids [{References(6, Fields)}] >>";

            AssertRefused(WithFields(1, [parent, .. Enumerable.Range(0, Fields).Select(i => $"<< /T (k{i}) >>")]));
        }

        // the stream is damaged, so nothing of it is kept, and each field asked for it again
        [Fact]
        public void AnObjectStreamThatIsRefused_Should_BeDecodedOnce()
        {
            const int decoded = 4 * 1024 * 1024;

            var pdf = WithFieldsInObjectStreams(fields: 200, count: 1, first: 4, Padded("x", decoded));

            foreach (var validator in Validators())
            {
                var allocated = AllocatedBytes(() => Assert.Empty(validator.Validate(pdf)));

                Assert.True(allocated < 10 * decoded, $"{allocated} bytes for a stream of {decoded}");
            }
        }

        // a stream above the limit of one stream is refused in the middle; what it gave until then counts for the document
        [Fact]
        public void ObjectStreamsThatAreRefusedInTheMiddle_Should_CountForTheDocument()
        {
            var tooLarge = Padded("x", PdfLimits.MaxDecodedStream + 1024);

            AssertRefused(WithFieldsInObjectStreams(fields: 3, count: 1, first: 4, tooLarge, tooLarge, tooLarge), "in total");
        }

        // the bytes of a stream without a filter stay in memory as they are
        [Fact]
        public void StreamsWithoutAFilter_Should_CountForTheDocument()
        {
            var dictionary = new PdfScanner(Latin1("<< /Type /ObjStm >>"), 0).ReadDictionary();
            var raw = new byte[PdfLimits.MaxRawStream];

            Assert.Same(raw, PdfStreamDecoder.Decode(dictionary, raw));
            Assert.Same(raw, PdfStreamDecoder.Decode(dictionary, raw));
            Assert.Throws<MalformedPdfException>(() => PdfStreamDecoder.Decode(dictionary, raw));
        }

        // the objects lie over one another: object streams that share their bytes, each copied before it is refused. They are
        // few and long, so that the copies spend the budget and not the headers
        [Fact]
        public void ObjectStreamsThatShareTheirBytes_Should_BeRefused()
        {
            AssertRefused(WithObjectStreamsOverOneAnother(streams: 200, length: 4_000_000));
        }

        // two bytes of the file make one entry in memory
        [Fact]
        public void ADictionaryWithMillionsOfEmptyKeys_Should_BeRefused()
        {
            AssertRefused(WithFields(1, $"<< {new string('/', 2 * PdfLimits.MaxDictionaryEntries + 2)} >>"), "entries");
        }

        // the count of the objects in a stream is a claim, and a table of that size was made before the first of them was read
        [Fact]
        public void TheCountOfAnObjectStream_Should_NotSizeATable()
        {
            const int decoded = 16 * 1024 * 1024;

            var pdf = WithFieldsInObjectStreams(fields: 1, count: decoded / 4, first: 4, Padded("x", decoded));
            var structure = PdfStructure.Parse(pdf);
            var allocated = AllocatedBytes(() => Assert.Throws<MalformedPdfException>(() => structure.ReadObject(new PdfRef(10, 0))));

            // the decoded bytes with the growth of their buffer are 48 MiB, and the table was 80 MiB more
            Assert.True(allocated < 4 * decoded, $"{allocated} bytes for a stream of {decoded}");
        }

        // a table of the objects that the document does not have would take ten times the bytes of the stream
        [Fact]
        public void ObjectsOfAStream_ThatTheDocumentDoesNotKnow_Should_NotBeKept()
        {
            var header = new StringBuilder();
            var count = 0;

            while (header.Length < 15 * 1024 * 1024)
            {
                header.Append(1_000_000 + count++).Append(" 0 ");
            }

            var pdf = WithFieldsInObjectStreams(fields: 1, count, header.Length, Latin1(header + " << >>"));
            var structure = PdfStructure.Parse(pdf);
            var allocated = AllocatedBytes(() => Assert.Throws<MalformedPdfException>(() => structure.ReadObject(new PdfRef(10, 0))));

            Assert.True(allocated < 4L * header.Length, $"{allocated} bytes for a stream of {header.Length}");
        }

        // the result holds the texts of each signature, and all of these fields name one signature dictionary: 60 KB of a file
        // took 20 GB of memory
        [Theory]
        [InlineData("/Name", '(', ')')]
        [InlineData("/Reason", '(', ')')]
        [InlineData("/Location", '<', '>')]
        [InlineData("/M", '(', ')')]
        [InlineData("/SubFilter", '/', ' ')]
        public void ATextOfASignature_Should_HaveALimit(string key, char open, char close)
        {
            foreach (var validator in Validators())
            {
                Assert.Single(validator.Validate(Document(PdfLimits.MaxSignatureText - 2)));
                Assert.Contains(key, Assert.Throws<MalformedPdfException>(() => validator.Validate(Document(PdfLimits.MaxSignatureText + 1))).Message, StringComparison.Ordinal);
            }

            byte[] Document(int length) => WithFields(1, "<< /FT /Sig /T (s) /V 6 0 R >>", $"<< {key} {open}{new string('4', length)}{close} >>");
        }

        // each text is below its limit, and the fields that share it make the parser copy it again and again
        [Fact]
        public void SignatureFields_ThatShareALongText_Should_BeRefused()
        {
            var pdf = WithFields(PdfLimits.MaxSignatures, [.. Enumerable.Repeat($"<< /FT /Sig /T (s) /V {5 + PdfLimits.MaxSignatures} 0 R >>", PdfLimits.MaxSignatures), $"<< /Name ({new string('A', 250_000)}) >>"]);

            foreach (var validator in Validators())
            {
                Assert.Contains("many times", Assert.Throws<MalformedPdfException>(() => validator.Validate(pdf)).Message, StringComparison.Ordinal);
            }
        }

        // the page tree names one node many times. Each visit finds its keys behind all the other entries of the node, or looks at
        // all of them and finds nothing (a page, which has no /Kids)
        [Theory]
        [InlineData("/Count 1 /Kids []")]
        [InlineData("/Type /Page")]
        public void ASearchThroughTheEntriesOfADictionary_Should_CountAsRead(string lastEntries)
        {
            const int visits = 1000;

            var node = $"<< {string.Concat(Enumerable.Repeat("/A 1 ", 200_000))} {lastEntries} >>";
            var pdf = TestPdf.Create(pageExtras: $"/Kids [{string.Concat(Enumerable.Repeat("5 0 R ", visits))} 6 0 R]", extraObjects: [node, "<< /Type /Page >>"]);
            var page = lastEntries.Contains("/Kids", StringComparison.Ordinal) ? 1 : visits + 1;
            var options = new PdfSigningOptions { Certificate = TestCertificates.Rsa, Appearance = new PdfSignatureAppearance { PageNumber = page } };

            foreach (var signer in Signers())
            {
                Assert.Contains("many times", Assert.Throws<MalformedPdfException>(() => signer.Sign(pdf, options)).Message, StringComparison.Ordinal);
            }
        }

        // the walk over the fields skips the first failure; the next part that needs the stream must get the same answer
        [Fact]
        public void AnObjectStreamWithAnUnknownFilter_Should_BeUnsupportedEachTime()
        {
            var pdf = WithObjectStreams("/LZWDecode", "/Annots 11 0 R", fields: 2, count: 2, first: 10, Padded("10 0 11 6 << >> []", 100));

            foreach (var signer in Signers())
            {
                Assert.Throws<UnsupportedPdfException>(() => signer.Sign(pdf, Options));
            }

            // control: with a filter that the parser has, the same document is signed
            Assert.NotEmpty(Signers()[0].Sign(WithObjectStreams("/FlateDecode", "/Annots 11 0 R", fields: 2, count: 2, first: 10, Padded("10 0 11 6 << >> []", 100)), Options));
        }

        // the default hash of a number is the number: multiples of the size of a table all go into one chain
        [Theory]
        [InlineData(36353)]
        [InlineData(75431)]
        [InlineData(1 << 16)]
        public void TheHashOfAnObjectNumber_Should_NotFollowFromTheFile(int tableSize)
        {
            var numbers = Enumerable.Range(0, int.MaxValue / tableSize).Select(i => i * tableSize).ToArray();

            Assert.Single(numbers.Select(x => EqualityComparer<int>.Default.GetHashCode(x) % tableSize).Distinct()); // control

            var chains = numbers.GroupBy(x => (uint)ObjectNumberComparer.Instance.GetHashCode(x) % tableSize);

            Assert.InRange(chains.Max(x => x.Count()), 1, 30);
        }

        // a search of the source, as InteropBoundaryTests is: each table with a number of the file as its key has the comparer
        [Fact]
        public void EachTableOfObjectNumbers_Should_UseItsOwnHash()
        {
            var code = InteropBoundaryTests.WithoutComments(File.ReadAllText(Path.Combine(InteropBoundaryTests.LibraryDirectory(), "PdfSigning", "PdfStructure.cs")));
            var made = code.Split('\n').Where(line => Regex.IsMatch(line, @"(Dictionary|HashSet)<int\b") && Regex.IsMatch(line, @"\bnew\b")).ToList();

            Assert.Equal(8, made.Count); // control: the tables of today
            Assert.All(made, x => Assert.Contains("(ObjectNumberComparer.Instance);", x, StringComparison.Ordinal));
        }

        // the other side of the budget: a form of the largest size that the parser walks, signed three times
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ALargeForm_Should_BeSignedAndValidated(bool inObjectStream)
        {
            const int fields = 9_000;

            var bodies = Enumerable.Range(0, fields).Select(i =>
                $"<< /Type /Annot /Subtype /Widget /FT /Tx /T (field{i}) /Rect [10 {i} 200 {i + 10}] /F 4 /P 3 0 R /DA (/Helv 12 Tf 0 g) /V (value {i}) >>").ToArray();

            byte[] pdf;

            if (inObjectStream)
            {
                var header = new StringBuilder();
                var content = new StringBuilder();

                for (var i = 0; i < fields; i++)
                {
                    header.Append(10 + i).Append(' ').Append(content.Length).Append(' ');
                    content.Append(bodies[i]).Append('\n');
                }

                pdf = WithFieldsInObjectStreams(fields, fields, header.Length, Latin1(header.ToString() + content));
            }
            else
            {
                pdf = WithFields(fields, bodies);
            }

            for (var i = 0; i < 3; i++)
            {
                pdf = Signers()[i % 2].Sign(pdf, Options);
            }

            foreach (var validator in Validators())
            {
                var signatures = validator.Validate(pdf, TestPdf.IntegrityOnly);

                Assert.Equal(["Signature1", "Signature2", "Signature3"], signatures.Select(s => s.FieldName));
                Assert.All(signatures, s => Assert.True(s.IsValid, string.Join(' ', s.Errors)));
            }
        }
    }
}
