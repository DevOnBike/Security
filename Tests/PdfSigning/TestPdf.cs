using System.Text;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Builds small, valid PDFs with a classic xref table (the layout Skia/QuestPDF produces).
    /// </summary>
    internal static class TestPdf
    {
        /// <summary>
        /// Options for tests that are about integrity, structure or policy and sign with a self-signed test certificate:
        /// chain validation is on by default since 11.2.0 and would reject every such signature for a reason the test is not about.
        /// </summary>
        public static PdfValidationOptions IntegrityOnly => new() { ValidateCertificateChain = false };

        public static byte[] Create(string pageExtras = "", string catalogExtras = "", string trailerExtras = "", params string[] extraObjects)
        {
            var builder = new StringBuilder("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n");
            var offsets = new List<int>();

            void Object(string body)
            {
                offsets.Add(builder.Length);
                builder.Append(offsets.Count).Append(" 0 obj\n").Append(body).Append("\nendobj\n");
            }

            Object($"<< /Type /Catalog /Pages 2 0 R {catalogExtras} >>");
            Object("<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R {pageExtras} >>");

            var content = "0 0 m 100 100 l S";

            Object($"<< /Length {content.Length} >>\nstream\n{content}\nendstream");

            foreach (var body in extraObjects)
            {
                Object(body); // objects 5, 6, ...
            }

            var size = offsets.Count + 1;
            var xref = builder.Length;

            builder.Append("xref\n0 ").Append(size).Append("\n0000000000 65535 f \n");

            foreach (var offset in offsets)
            {
                builder.Append(offset.ToString("D10")).Append(" 00000 n \n");
            }

            builder.Append("trailer\n<< /Size ").Append(size).Append(" /Root 1 0 R /ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>] ")
                .Append(trailerExtras).Append(">>\nstartxref\n").Append(xref).Append("\n%%EOF\n");

            return Encoding.Latin1.GetBytes(builder.ToString());
        }

        /// <summary>
        /// A document with a nested page tree: root 2 (/Count 3) has kids 3 (a /Pages node with pages 5 and 6) and 4 (a page).
        /// In document order the pages are 5, 6, 4.
        /// </summary>
        public static byte[] CreateNestedPages()
        {
            var builder = new StringBuilder("%PDF-1.7\n");
            var offsets = new SortedDictionary<int, int>();

            void Object(int number, string body)
            {
                offsets[number] = builder.Length;
                builder.Append(number).Append(" 0 obj\n").Append(body).Append("\nendobj\n");
            }

            const string page = "/Type /Page /MediaBox [0 0 595 842]";

            Object(1, "<< /Type /Catalog /Pages 2 0 R >>");
            Object(2, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 3 >>");
            Object(3, "<< /Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 2 >>");
            Object(4, $"<< {page} /Parent 2 0 R >>");
            Object(5, $"<< {page} /Parent 3 0 R >>");
            Object(6, $"<< {page} /Parent 3 0 R >>");

            var xref = builder.Length;

            builder.Append("xref\n0 7\n0000000000 65535 f \n");

            foreach (var offset in offsets.Values)
            {
                builder.Append(offset.ToString("D10")).Append(" 00000 n \n");
            }

            builder.Append("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");

            return Encoding.Latin1.GetBytes(builder.ToString());
        }

        /// <summary>Appends an incremental update that redefines the first page.</summary>
        public static byte[] WithUpdatedPage(byte[] pdf, string pageExtras)
        {
            var previousXref = int.Parse(Encoding.Latin1.GetString(pdf).Split("startxref\n")[^1].Split('\n')[0]);
            var builder = new StringBuilder();
            var pageOffset = pdf.Length;

            builder.Append("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R ")
                .Append(pageExtras).Append(" >>\nendobj\n");

            var xref = pdf.Length + builder.Length;

            builder.Append("xref\n3 1\n").Append(pageOffset.ToString("D10")).Append(" 00000 n \n")
                .Append("trailer\n<< /Size 5 /Root 1 0 R /Prev ").Append(previousXref).Append(" >>\nstartxref\n")
                .Append(xref).Append("\n%%EOF\n");

            return [.. pdf, .. Encoding.Latin1.GetBytes(builder.ToString())];
        }

        /// <summary>
        /// A document that stores its cross-reference in an xref stream, optionally Flate-compressed with a
        /// PNG "Up" predictor (as real writers do) and optionally packing catalog, page tree and page into
        /// an object stream. Objects: 1 catalog, 2 pages, 3 page, 4 content, 5 object stream (if used), last = xref stream.
        /// </summary>
        public static byte[] CreateWithXrefStream(bool compressed = true, bool objectStream = true)
        {
            using var file = new MemoryStream();

            void Write(string text) => file.Write(Encoding.Latin1.GetBytes(text));

            Write("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n");

            var offsets = new Dictionary<int, (int Kind, long Field2, int Field3)>
            {
                [0] = (0, 0, 65535)
            };

            const string catalog = "<< /Type /Catalog /Pages 2 0 R >>";
            const string pages = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
            const string page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>";

            void Object(int number, string body)
            {
                offsets[number] = (1, file.Length, 0);
                Write($"{number} 0 obj\n{body}\nendobj\n");
            }

            if (!objectStream)
            {
                Object(1, catalog);
                Object(2, pages);
                Object(3, page);
            }

            const string content = "0 0 m 100 100 l S";

            Object(4, $"<< /Length {content.Length} >>\nstream\n{content}\nendstream");

            var size = 5;

            if (objectStream)
            {
                var bodies = new[] { catalog, pages, page };
                var header = new StringBuilder();
                var objects = new StringBuilder();

                for (var i = 0; i < bodies.Length; i++)
                {
                    header.Append(i + 1).Append(' ').Append(objects.Length).Append(' ');
                    objects.Append(bodies[i]).Append('\n');
                    offsets[i + 1] = (2, 5, i);
                }

                var payload = Encoding.Latin1.GetBytes(header.ToString() + objects);
                var stored = compressed ? Deflate(payload) : payload;
                var filter = compressed ? " /Filter /FlateDecode" : "";

                offsets[5] = (1, file.Length, 0);
                Write($"5 0 obj\n<< /Type /ObjStm /N 3 /First {header.Length}{filter} /Length {stored.Length} >>\nstream\n");
                file.Write(stored);
                Write("\nendstream\nendobj\n");

                size = 6;
            }

            var xrefNumber = size;
            var xrefOffset = file.Length;

            offsets[xrefNumber] = (1, xrefOffset, 0);

            // rows: type(1) offset(4) generation/index(2)
            var rows = new List<byte[]>();

            for (var number = 0; number <= xrefNumber; number++)
            {
                var (kind, field2, field3) = offsets.TryGetValue(number, out var known) ? known : (0, 0L, 0);

                rows.Add([(byte)kind, (byte)(field2 >> 24), (byte)(field2 >> 16), (byte)(field2 >> 8), (byte)field2, (byte)(field3 >> 8), (byte)field3]);
            }

            byte[] data;
            var parameters = "";

            if (compressed)
            {
                // PNG "Up" predictor: every row stored as the difference to the previous one
                var predicted = new List<byte>();
                var previous = new byte[7];

                foreach (var row in rows)
                {
                    predicted.Add(2);

                    for (var i = 0; i < row.Length; i++)
                    {
                        predicted.Add((byte)(row[i] - previous[i]));
                    }

                    previous = row;
                }

                data = Deflate([.. predicted]);
                parameters = " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 >>";
            }
            else
            {
                data = [.. rows.SelectMany(r => r)];
            }

            Write($"{xrefNumber} 0 obj\n<< /Type /XRef /Size {xrefNumber + 1} /W [1 4 2] /Root 1 0 R " +
                "/ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>]" +
                $"{parameters} /Length {data.Length} >>\nstream\n");
            file.Write(data);
            Write($"\nendstream\nendobj\nstartxref\n{xrefOffset}\n%%EOF\n");

            return file.ToArray();
        }

        /// <summary>
        /// A hybrid-reference file: a classic table that hides the page (object 3, free in the table) plus an
        /// <c>/XRefStm</c> stream that points it into an object stream.
        /// </summary>
        public static byte[] CreateHybrid()
        {
            using var file = new MemoryStream();

            void Write(string text) => file.Write(Encoding.Latin1.GetBytes(text));

            Write("%PDF-1.5\n");

            var offsets = new Dictionary<int, long>();

            void Object(int number, string body)
            {
                offsets[number] = file.Length;
                Write($"{number} 0 obj\n{body}\nendobj\n");
            }

            Object(1, "<< /Type /Catalog /Pages 2 0 R >>");
            Object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object(4, "<< /Length 0 >>\nstream\n\nendstream");

            var page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>";
            var header = "3 0 ";

            offsets[5] = file.Length;
            Write($"5 0 obj\n<< /Type /ObjStm /N 1 /First {header.Length} /Length {header.Length + page.Length} >>\nstream\n{header}{page}\nendstream\nendobj\n");

            // the supplementary stream only describes object 3 (type 2: object stream 5, index 0)
            var streamOffset = file.Length;
            byte[] row = [2, 0, 0, 0, 5, 0, 0];

            Write($"6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Index [3 1] /Length {row.Length} >>\nstream\n");
            file.Write(row);
            Write("\nendstream\nendobj\n");

            var xref = file.Length;

            Write("xref\n0 7\n0000000000 65535 f \n");

            for (var number = 1; number <= 6; number++)
            {
                Write(offsets.TryGetValue(number, out var offset) ? $"{offset:D10} 00000 n \n" : "0000000000 00000 f \n");
            }

            Write($"trailer\n<< /Size 7 /Root 1 0 R /XRefStm {streamOffset} >>\nstartxref\n{xref}\n%%EOF\n");

            return file.ToArray();
        }

        private static byte[] Deflate(byte[] data)
        {
            using var sink = new MemoryStream();

            using (var zlib = new System.IO.Compression.ZLibStream(sink, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            {
                zlib.Write(data);
            }

            return sink.ToArray();
        }

        /// <summary>A valid PDF whose single page has a stream of <paramref name="megabytes"/> MB of filler.</summary>
        internal static void WriteLarge(string path, int megabytes)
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
    }
}
