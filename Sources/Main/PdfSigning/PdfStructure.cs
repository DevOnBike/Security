using System.Globalization;
using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    internal readonly record struct PdfRef(int Number, int Generation)
    {
        public override string ToString() => $"{Number} {Generation} R";
    }

    internal sealed class PdfObject
    {
        public PdfObject(PdfRef reference, PdfDictionary dictionary)
        {
            Reference = reference;
            Dictionary = dictionary;
        }

        public PdfRef Reference { get; }

        public PdfDictionary Dictionary { get; }
    }

    /// <summary>
    /// The parts of a PDF file needed to append an incremental update: the cross-reference chain,
    /// the newest trailer, and access to ordinary (non-stream) objects.
    /// Only classic <c>xref</c> tables are understood; xref streams, object streams and encryption are rejected.
    /// </summary>
    internal sealed class PdfStructure
    {
        private readonly Dictionary<int, int> _offsets = new();

        private PdfStructure(byte[] data)
        {
            Data = data;
        }

        public byte[] Data { get; }

        /// <summary>Offset of the newest cross-reference section (the file's <c>startxref</c> value).</summary>
        public int StartXref { get; private set; }

        /// <summary>Value of the newest trailer's <c>/Size</c>: the first unused object number.</summary>
        public int Size { get; private set; }

        public PdfRef Root { get; private set; }

        public PdfRef? Info { get; private set; }

        /// <summary>Raw text of the trailer's <c>/ID</c> value, or null.</summary>
        public string Id { get; private set; }

        public static PdfStructure Parse(byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);

            var head = data.AsSpan(0, Math.Min(data.Length, 1024));

            if (head.IndexOf("%PDF-"u8) < 0)
            {
                throw new FormatException("The input is not a PDF document (missing %PDF- header).");
            }

            var tailStart = Math.Max(0, data.Length - 2048);
            var marker = data.AsSpan(tailStart).LastIndexOf("startxref"u8);

            if (marker < 0)
            {
                throw new FormatException("Malformed PDF: 'startxref' not found near the end of the file.");
            }

            var structure = new PdfStructure(data);
            var scanner = new PdfScanner(data, tailStart + marker + "startxref".Length);

            if (!scanner.TryReadInt(out var startXref) || startXref <= 0 || startXref >= data.Length)
            {
                throw new FormatException("Malformed PDF: invalid startxref offset.");
            }

            structure.StartXref = startXref;
            structure.ReadXrefChain(startXref);

            return structure;
        }

        public PdfObject ReadObject(PdfRef reference)
        {
            if (!_offsets.TryGetValue(reference.Number, out var offset) || offset < 0)
            {
                throw new NotSupportedException(
                    $"Object {reference.Number} is not addressable through a classic xref entry " +
                    "(it may live in an object stream, which is not supported).");
            }

            var scanner = new PdfScanner(Data, offset);

            if (!scanner.TryReadInt(out var number) || !scanner.TryReadInt(out var generation) || scanner.ReadToken() != "obj")
            {
                throw new FormatException($"Malformed PDF: object header expected at offset {offset}.");
            }

            if (number != reference.Number)
            {
                throw new FormatException($"Malformed PDF: xref points object {reference.Number} at object {number}.");
            }

            var dictionary = scanner.ReadDictionary();

            return new PdfObject(new PdfRef(number, generation), dictionary);
        }

        public PdfRef ReadRef(PdfEntry entry)
        {
            var scanner = new PdfScanner(Data, entry.ValueStart);

            if (!scanner.TryReadInt(out var number) || !scanner.TryReadInt(out var generation) || scanner.ReadToken() != "R")
            {
                throw new FormatException($"Malformed PDF: indirect reference expected for {entry.Key}.");
            }

            return new PdfRef(number, generation);
        }

        public string Text(int start, int end) => Encoding.Latin1.GetString(Data, start, end - start);

        /// <summary>Follows <c>/Kids</c> from the page tree root down to the first leaf page.</summary>
        public PdfObject FindFirstPage(PdfRef pagesRoot)
        {
            var current = pagesRoot;

            for (var depth = 0; depth < 64; depth++)
            {
                var obj = ReadObject(current);

                if (!obj.Dictionary.TryGet("/Kids", out var kids))
                {
                    return obj;
                }

                var scanner = new PdfScanner(Data, kids.ValueStart);

                scanner.Expect("[");

                if (!scanner.TryReadInt(out var number) || !scanner.TryReadInt(out var generation) || scanner.ReadToken() != "R")
                {
                    throw new FormatException("Malformed PDF: the page tree has no pages.");
                }

                current = new PdfRef(number, generation);
            }

            throw new FormatException("Malformed PDF: the page tree is too deep.");
        }

        private void ReadXrefChain(int offset)
        {
            var visited = new HashSet<int>();
            var newest = true;

            while (true)
            {
                if (!visited.Add(offset))
                {
                    throw new FormatException("Malformed PDF: cyclic xref chain.");
                }

                var scanner = new PdfScanner(Data, offset);

                if (!scanner.Peek("xref"))
                {
                    throw new NotSupportedException(
                        "The document uses a cross-reference stream, which is not supported yet. " +
                        "Only classic 'xref' tables are handled (documents generated by QuestPDF/Skia use them).");
                }

                scanner.Expect("xref");

                while (true)
                {
                    scanner.SkipWhitespace();

                    if (scanner.Peek("trailer"))
                    {
                        break;
                    }

                    if (!scanner.TryReadInt(out var first) || !scanner.TryReadInt(out var count))
                    {
                        throw new FormatException($"Malformed PDF: xref subsection header expected at offset {scanner.Position}.");
                    }

                    for (var i = 0; i < count; i++)
                    {
                        var entryOffset = scanner.ReadToken();
                        scanner.ReadToken(); // generation
                        var kind = scanner.ReadToken();

                        if (!long.TryParse(entryOffset, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
                        {
                            throw new FormatException("Malformed PDF: invalid xref entry.");
                        }

                        _offsets.TryAdd(first + i, kind == "n" ? (int)parsed : -1);
                    }
                }

                scanner.Expect("trailer");

                var trailer = scanner.ReadDictionary();

                if (trailer.Contains("/XRefStm"))
                {
                    throw new NotSupportedException("Hybrid-reference files (/XRefStm) are not supported yet.");
                }

                if (newest)
                {
                    ReadNewestTrailer(trailer);
                    newest = false;
                }

                if (!trailer.TryGet("/Prev", out var prev))
                {
                    return;
                }

                var prevScanner = new PdfScanner(Data, prev.ValueStart);

                if (!prevScanner.TryReadInt(out offset) || offset <= 0 || offset >= Data.Length)
                {
                    throw new FormatException("Malformed PDF: invalid /Prev offset.");
                }
            }
        }

        private void ReadNewestTrailer(PdfDictionary trailer)
        {
            if (trailer.Contains("/Encrypt"))
            {
                throw new NotSupportedException("Encrypted documents are not supported. Sign the document before encrypting it, or sign an unencrypted copy.");
            }

            if (!trailer.TryGet("/Root", out var root))
            {
                throw new FormatException("Malformed PDF: the trailer has no /Root.");
            }

            Root = ReadRef(root);

            if (trailer.TryGet("/Info", out var info))
            {
                Info = ReadRef(info);
            }

            if (trailer.TryGet("/ID", out var id))
            {
                Id = Text(id.ValueStart, id.ValueEnd);
            }

            if (!trailer.TryGet("/Size", out var size)
                || !new PdfScanner(Data, size.ValueStart).TryReadInt(out var sizeValue)
                || sizeValue <= 0)
            {
                throw new FormatException("Malformed PDF: the trailer has no valid /Size.");
            }

            Size = sizeValue;
        }
    }
}
