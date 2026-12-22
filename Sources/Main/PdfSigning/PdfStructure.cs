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

        /// <summary>
        /// The object's dictionary. Its offsets refer to <see cref="PdfDictionary.Data"/>, which is the file
        /// itself for a regular object and the decoded stream for an object stored in an object stream.
        /// </summary>
        public PdfDictionary Dictionary { get; }
    }

    /// <summary>An object whose value is an array; offsets refer to <see cref="Data"/>.</summary>
    internal sealed record PdfArrayObject(PdfRef Reference, PdfBytes Data, int Start, int End);

    /// <summary>
    /// The parts of a PDF file needed to append an incremental update: the cross-reference chain
    /// (classic tables, cross-reference streams and hybrid files), the newest trailer, and access to
    /// ordinary objects including those packed into object streams. Encryption is rejected.
    /// </summary>
    internal sealed class PdfStructure
    {
        // Cross-reference entry kinds (ISO 32000-1, 7.5.8.3).
        private const int Free = 0;
        private const int InUse = 1;
        private const int Compressed = 2;

        private readonly Dictionary<int, XrefEntry> _entries = new();
        private readonly Dictionary<int, ObjectStream> _objectStreams = new();
        private readonly Dictionary<int, PdfObject> _objects = new();
        private long _decodedBytes;

        private PdfStructure(PdfBytes data)
        {
            Data = data;
        }

        public PdfBytes Data { get; }

        /// <summary>Offset of the newest cross-reference section (the file's <c>startxref</c> value).</summary>
        public int StartXref { get; private set; }

        /// <summary>
        /// True when the newest cross-reference section is a stream; an update must then be written as a
        /// cross-reference stream too. Hybrid files (classic table plus <c>/XRefStm</c>) report false.
        /// </summary>
        public bool UsesXrefStream { get; private set; }

        /// <summary>Value of the newest trailer's <c>/Size</c>: the first unused object number.</summary>
        public int Size { get; private set; }

        public PdfRef Root { get; private set; }

        public PdfRef? Info { get; private set; }

        /// <summary>Raw text of the trailer's <c>/ID</c> value, or null.</summary>
        public string Id { get; private set; }

        public static PdfStructure Parse(byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);

            return Parse(new PdfBytes(data));
        }

        public static PdfStructure Parse(PdfBytes data)
        {
            ArgumentNullException.ThrowIfNull(data);

            var head = data.ToArray(0, Math.Min(data.Length, 1024));

            if (head.AsSpan().IndexOf("%PDF-"u8) < 0)
            {
                throw new FormatException("The input is not a PDF document (missing %PDF- header).");
            }

            var tailStart = Math.Max(0, data.Length - 2048);
            var marker = data.ToArray(tailStart, data.Length - tailStart).AsSpan().LastIndexOf("startxref"u8);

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
            structure.FixSize();

            return structure;
        }

        public PdfObject ReadObject(PdfRef reference)
        {
            // Parsed objects are immutable views of the file; caching stops a hostile file from making the same
            // object be parsed over and over (a page tree or field tree whose references all point at one big object).
            if (_objects.TryGetValue(reference.Number, out var cached))
            {
                return cached;
            }

            var (data, position, actual) = LocateBody(reference);
            var scanner = new PdfScanner(data, position);

            scanner.SkipWhitespace();

            if (!scanner.Peek("<<"))
            {
                throw new FormatException($"Malformed PDF: object {reference.Number} is not a dictionary.");
            }

            var parsed = new PdfObject(actual, scanner.ReadDictionary());

            if (_objects.Count < PdfLimits.MaxCachedObjects)
            {
                _objects[reference.Number] = parsed;
            }

            return parsed;
        }

        /// <summary>Reads an object whose value is an array (for example an indirect <c>/Fields</c> or <c>/Annots</c>).</summary>
        public PdfArrayObject ReadArrayObject(PdfRef reference)
        {
            var (data, position, actual) = LocateBody(reference);
            var scanner = new PdfScanner(data, position);

            if (!scanner.Peek("["))
            {
                throw new FormatException($"Malformed PDF: object {reference.Number} was expected to be an array.");
            }

            var start = scanner.Position;

            return new PdfArrayObject(actual, data, start, scanner.SkipValue());
        }

        /// <summary>Indirect references listed in the array that starts at <paramref name="start"/> (other items are skipped).</summary>
        public static List<PdfRef> ReadReferences(PdfBytes data, int start)
        {
            var scanner = new PdfScanner(data, start);
            var references = new List<PdfRef>();

            scanner.Expect("[");

            while (!scanner.Peek("]"))
            {
                if (scanner.AtEnd)
                {
                    throw new FormatException("Malformed PDF: unterminated array.");
                }

                if (!scanner.TryReadRef(out var reference))
                {
                    scanner.SkipValue();

                    continue;
                }

                references.Add(reference);
            }

            return references;
        }

        /// <summary>
        /// Values of <paramref name="key"/> (an array of references, direct or indirect) in <paramref name="dictionary"/>;
        /// empty when the key is missing.
        /// </summary>
        public List<PdfRef> ReadReferenceArray(PdfDictionary dictionary, string key)
        {
            if (!dictionary.TryGet(key, out var entry))
            {
                return [];
            }

            if (dictionary.Data[entry.ValueStart] == (byte)'[')
            {
                return ReadReferences(dictionary.Data, entry.ValueStart);
            }

            var array = ReadArrayObject(ReadRef(dictionary, key));

            return ReadReferences(array.Data, array.Start);
        }

        /// <summary>
        /// Value of <paramref name="key"/> as a dictionary, whether it is written inline or as an indirect
        /// reference; null when the key is missing or holds something else.
        /// </summary>
        public PdfDictionary ReadDictionaryValue(PdfDictionary owner, string key)
        {
            if (!owner.TryGet(key, out var entry))
            {
                return null;
            }

            if (owner.TryGetRef(key, out var reference))
            {
                return ReadObject(reference).Dictionary;
            }

            var scanner = new PdfScanner(owner.Data, entry.ValueStart);

            return scanner.Peek("<<") ? scanner.ReadDictionary() : null;
        }

        /// <summary>
        /// The dictionaries listed under <paramref name="key"/> of <paramref name="owner"/>: an array written inline or stored
        /// as an indirect object, whose items are inline dictionaries or references to dictionaries. Other items are skipped.
        /// </summary>
        public List<PdfDictionary> ReadDictionaryArray(PdfDictionary owner, string key)
        {
            var result = new List<PdfDictionary>();

            if (!owner.TryGet(key, out var entry))
            {
                return result;
            }

            PdfBytes data;
            int start;

            if (owner.Data[entry.ValueStart] == (byte)'[')
            {
                data = owner.Data;
                start = entry.ValueStart;
            }
            else
            {
                var array = ReadArrayObject(ReadRef(owner, key));

                data = array.Data;
                start = array.Start;
            }

            var scanner = new PdfScanner(data, start);

            scanner.Expect("[");

            while (!scanner.Peek("]"))
            {
                if (scanner.AtEnd)
                {
                    throw new FormatException("Malformed PDF: unterminated array.");
                }

                if (scanner.Peek("<<"))
                {
                    result.Add(scanner.ReadDictionary());
                }
                else if (scanner.TryReadRef(out var reference))
                {
                    result.Add(ReadObject(reference).Dictionary);
                }
                else
                {
                    scanner.SkipValue();
                }

                if (result.Count > 64)
                {
                    throw new FormatException("Malformed PDF: an array lists implausibly many dictionaries.");
                }
            }

            return result;
        }

        /// <summary>
        /// Fully qualified names (<c>parent.child</c>) of the existing form fields, read best-effort:
        /// unreadable branches are skipped. Used to choose a free signature field name.
        /// </summary>
        public HashSet<string> ReadFieldNames(PdfDictionary acroForm)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);

            WalkFields(acroForm, (name, _, _) =>
            {
                if (name.Length > 0)
                {
                    names.Add(name);
                }
            });

            return names;
        }

        /// <summary>
        /// Signature fields (<c>/FT /Sig</c>, inherited from parents) of the form with their signature
        /// dictionaries (<c>/V</c>); fields that are not signed yet are skipped.
        /// </summary>
        public List<(string FieldName, PdfDictionary Signature)> ReadSignatures(PdfDictionary acroForm)
        {
            var signatures = new List<(string, PdfDictionary)>();

            WalkFields(acroForm, (name, field, fieldType) =>
            {
                if (fieldType == "/Sig" && ReadDictionaryValue(field, "/V") is { } signature)
                {
                    signatures.Add((name, signature));
                }
            });

            return signatures;
        }

        private void WalkFields(PdfDictionary acroForm, Action<string, PdfDictionary, string> visit)
        {
            var budget = 10000;
            var seen = new HashSet<int>(); // each field object once: no cycles, and a huge /Kids array is parsed once, not once per reference

            void Walk(List<PdfRef> fields, string prefix, string inheritedType, int depth)
            {
                foreach (var reference in fields)
                {
                    if (--budget < 0 || depth > 16)
                    {
                        return;
                    }

                    if (!seen.Add(reference.Number))
                    {
                        continue;
                    }

                    try
                    {
                        var field = ReadObject(reference).Dictionary;
                        var name = prefix;
                        var type = field.GetName("/FT") ?? inheritedType;

                        if (field.TryGet("/T", out var title) && PdfText.Decode(field.Text(title)) is { } partial)
                        {
                            name = prefix.Length == 0 ? partial : prefix + "." + partial;
                        }

                        visit(name, field, type);

                        Walk(ReadReferenceArray(field, "/Kids"), name, type, depth + 1);
                    }
                    catch (Exception exception) when (exception is FormatException or NotSupportedException)
                    {
                        // best effort only
                    }
                }
            }

            try
            {
                Walk(ReadReferenceArray(acroForm, "/Fields"), string.Empty, null, 0);
            }
            catch (Exception exception) when (exception is FormatException or NotSupportedException)
            {
                // an unreadable /Fields array simply yields no fields
            }
        }

        private (PdfBytes Data, int Position, PdfRef Reference) LocateBody(PdfRef reference)
        {
            if (!_entries.TryGetValue(reference.Number, out var entry) || entry.Kind == Free)
            {
                throw new FormatException($"Malformed PDF: object {reference.Number} is not in use (missing or free cross-reference entry).");
            }

            if (entry.Kind == Compressed)
            {
                if (entry.Field2 is < 0 or > int.MaxValue)
                {
                    throw new FormatException($"Malformed PDF: object {reference.Number} names an invalid object stream.");
                }

                var (streamData, offset) = LocateCompressed(reference, (int)entry.Field2);

                return (streamData, offset, new PdfRef(reference.Number, 0));
            }

            if (entry.Kind != InUse)
            {
                throw new FormatException($"Malformed PDF: object {reference.Number} has an unknown cross-reference entry type {entry.Kind}.");
            }

            if (entry.Field2 < 0 || entry.Field2 >= Data.Length)
            {
                throw new FormatException($"Malformed PDF: the offset of object {reference.Number} lies outside the file.");
            }

            var position = (int)entry.Field2;
            var scanner = new PdfScanner(Data, position);

            if (!scanner.TryReadInt(out var number) || !scanner.TryReadInt(out var generation) || scanner.ReadToken() != "obj")
            {
                throw new FormatException($"Malformed PDF: object header expected at offset {position}.");
            }

            if (number != reference.Number)
            {
                throw new FormatException($"Malformed PDF: xref points object {reference.Number} at object {number}.");
            }

            return (Data, scanner.Position, new PdfRef(number, generation));
        }

        public PdfRef ReadRef(PdfDictionary dictionary, string key)
        {
            if (!dictionary.TryGetRef(key, out var reference))
            {
                throw new FormatException($"Malformed PDF: an indirect reference was expected for {key}.");
            }

            return reference;
        }

        /// <summary>The first leaf page of the page tree.</summary>
        public PdfObject FindFirstPage(PdfRef pagesRoot) => FindPage(pagesRoot, 0, out _);

        /// <summary>
        /// Finds the leaf page at the zero-based <paramref name="index"/> in document order. <paramref name="pageCount"/>
        /// is the number of pages when the whole tree had to be walked, otherwise the root's <c>/Count</c> or -1.
        /// Throws <see cref="ArgumentOutOfRangeException"/> when the document has fewer pages.
        /// </summary>
        public PdfObject FindPage(PdfRef pagesRoot, int index, out int pageCount)
        {
            var budget = 100000;
            var remaining = index;
            var root = ReadObject(pagesRoot);

            pageCount = root.Dictionary.TryGetInt("/Count", out var declared) ? declared : -1;

            var found = Descend(root, ref remaining, ref budget, 0);

            if (found is null && index == 0)
            {
                throw new FormatException("Malformed PDF: the page tree has no pages.");
            }

            if (found is null)
            {
                throw new ArgumentOutOfRangeException(nameof(index), index + 1,
                    "The document has fewer pages than the requested page number.");
            }

            return found;
        }

        private PdfObject Descend(PdfObject node, ref int remaining, ref int budget, int depth)
        {
            if (--budget < 0 || depth > 64)
            {
                throw new FormatException("Malformed PDF: the page tree is too large or too deep.");
            }

            if (!node.Dictionary.Contains("/Kids"))
            {
                if (remaining == 0)
                {
                    return node;
                }

                remaining--;

                return null;
            }

            foreach (var kid in ReadReferenceArray(node.Dictionary, "/Kids"))
            {
                var child = ReadObject(kid);

                // skip a whole subtree when its declared page count says the wanted page is not inside
                if (child.Dictionary.Contains("/Kids") && child.Dictionary.TryGetInt("/Count", out var count) && count >= 0 && remaining >= count)
                {
                    remaining -= count;

                    continue;
                }

                var found = Descend(child, ref remaining, ref budget, depth + 1);

                if (found is not null)
                {
                    return found;
                }
            }

            return null;
        }

        private (PdfBytes Data, int Offset) LocateCompressed(PdfRef reference, int streamNumber)
        {
            if (!_objectStreams.TryGetValue(streamNumber, out var stream))
            {
                stream = LoadObjectStream(streamNumber);
                _objectStreams[streamNumber] = stream;
            }

            if (!stream.Offsets.TryGetValue(reference.Number, out var offset))
            {
                throw new FormatException($"Malformed PDF: object {reference.Number} is not in object stream {streamNumber}.");
            }

            return (stream.Data, offset);
        }

        private ObjectStream LoadObjectStream(int number)
        {
            if (!_entries.TryGetValue(number, out var entry) || entry.Kind != InUse)
            {
                throw new FormatException($"Malformed PDF: object stream {number} is not an ordinary in-use object.");
            }

            if (entry.Field2 < 0 || entry.Field2 >= Data.Length)
            {
                throw new FormatException($"Malformed PDF: the offset of object stream {number} lies outside the file.");
            }

            var (dictionary, raw) = ReadStreamObject((int)entry.Field2, number);

            if (dictionary.GetName("/Type") != "/ObjStm")
            {
                throw new FormatException($"Malformed PDF: object {number} is not an object stream.");
            }

            if (!dictionary.TryGetInt("/N", out var count) || !dictionary.TryGetInt("/First", out var first) || count < 0 || first < 0)
            {
                throw new FormatException($"Malformed PDF: object stream {number} lacks /N or /First.");
            }

            var data = new PdfBytes(Decode(dictionary, raw));

            // every header entry is at least "n o " (4 bytes), so a larger /N is a lie (and would size a huge table)
            if (count > data.Length / 4 + 1 || first > data.Length)
            {
                throw new FormatException($"Malformed PDF: object stream {number} declares more objects than it can hold.");
            }

            var header = new PdfScanner(data, 0);
            var offsets = new Dictionary<int, int>(count);

            for (var i = 0; i < count; i++)
            {
                if (!header.TryReadInt(out var objectNumber) || !header.TryReadInt(out var relative) || (long)first + relative > data.Length)
                {
                    throw new FormatException($"Malformed PDF: object stream {number} has a damaged header.");
                }

                offsets.TryAdd(objectNumber, first + relative);
            }

            return new ObjectStream(data, offsets);
        }

        /// <summary>
        /// Reads the indirect stream object at <paramref name="offset"/>: its dictionary and the raw
        /// (still encoded) stream bytes.
        /// </summary>
        private (PdfDictionary Dictionary, byte[] Raw) ReadStreamObject(int offset, int? expectedNumber = null)
        {
            var scanner = new PdfScanner(Data, offset);

            if (!scanner.TryReadInt(out var number) || !scanner.TryReadInt(out _) || scanner.ReadToken() != "obj")
            {
                throw new FormatException($"Malformed PDF: object header expected at offset {offset}.");
            }

            if (expectedNumber is { } expected && number != expected)
            {
                throw new FormatException($"Malformed PDF: xref points object {expected} at object {number}.");
            }

            var dictionary = scanner.ReadDictionary();

            if (scanner.ReadToken() != "stream")
            {
                throw new FormatException($"Malformed PDF: object {number} is expected to be a stream.");
            }

            var position = scanner.Position;

            if (position < Data.Length && Data[position] == (byte)'\r')
            {
                position++;

                if (position < Data.Length && Data[position] == (byte)'\n')
                {
                    position++;
                }
            }
            else if (position < Data.Length && Data[position] == (byte)'\n')
            {
                position++;
            }

            int length;

            if (dictionary.TryGetInt("/Length", out var declared) && declared >= 0 && (long)position + declared <= Data.Length
                && new PdfScanner(Data, position + declared).Peek("endstream"))
            {
                length = declared;
            }
            else
            {
                // /Length is an indirect reference or wrong: fall back to locating endstream.
                var end = Data.IndexOf("endstream"u8, position);

                if (end < 0)
                {
                    throw new FormatException($"Malformed PDF: stream of object {number} has no endstream.");
                }

                length = end - position;

                if (length > 0 && Data[position + length - 1] == (byte)'\n')
                {
                    length--;
                }

                if (length > 0 && Data[position + length - 1] == (byte)'\r')
                {
                    length--;
                }
            }

            if (length > PdfLimits.MaxRawStream)
            {
                throw new FormatException($"Malformed PDF: the structural stream of object {number} is larger than {PdfLimits.MaxRawStream} bytes.");
            }

            return (dictionary, Data.ToArray(position, length));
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

                PdfDictionary trailer;
                var isStream = false;
                var scanner = new PdfScanner(Data, offset);

                if (scanner.Peek("xref"))
                {
                    scanner.Expect("xref");

                    var freedHere = ReadClassicSubsections(scanner);

                    scanner.Expect("trailer");

                    trailer = scanner.ReadDictionary();

                    if (trailer.TryGetInt("/XRefStm", out var hybrid))
                    {
                        // Hybrid-reference file: the stream supplements the table and takes precedence over /Prev.
                        if (hybrid <= 0 || hybrid >= Data.Length || !visited.Add(hybrid))
                        {
                            throw new FormatException("Malformed PDF: invalid /XRefStm offset.");
                        }

                        ReadXrefStream(hybrid, freedHere);
                    }
                }
                else
                {
                    trailer = ReadXrefStream(offset, null);
                    isStream = true;
                }

                if (newest)
                {
                    UsesXrefStream = isStream;
                    ReadNewestTrailer(trailer);
                    newest = false;
                }

                if (!trailer.TryGet("/Prev", out _))
                {
                    return;
                }

                if (!trailer.TryGetInt("/Prev", out offset) || offset <= 0 || offset >= Data.Length)
                {
                    throw new FormatException("Malformed PDF: invalid /Prev offset.");
                }
            }
        }

        /// <summary>Reads the table's subsections; returns the object numbers it lists as free (a hybrid file's stream may redefine those).</summary>
        private HashSet<int> ReadClassicSubsections(PdfScanner scanner)
        {
            var freed = new HashSet<int>();

            while (true)
            {
                scanner.SkipWhitespace();

                if (scanner.Peek("trailer"))
                {
                    return freed;
                }

                if (!scanner.TryReadInt(out var first) || !scanner.TryReadInt(out var count))
                {
                    throw new FormatException($"Malformed PDF: xref subsection header expected at offset {scanner.Position}.");
                }

                if ((long)first + count > int.MaxValue - 16)
                {
                    throw new FormatException("Malformed PDF: an xref subsection names object numbers that are out of range.");
                }

                for (var i = 0; i < count; i++)
                {
                    var entryOffset = scanner.ReadToken();
                    var generation = scanner.ReadToken();
                    var kind = scanner.ReadToken();

                    if (!long.TryParse(entryOffset, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                        || !int.TryParse(generation, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedGeneration))
                    {
                        throw new FormatException("Malformed PDF: invalid xref entry.");
                    }

                    if (_entries.Count >= PdfLimits.MaxXrefEntries)
                    {
                        throw new FormatException($"Malformed PDF: more than {PdfLimits.MaxXrefEntries} cross-reference entries.");
                    }

                    if (_entries.TryAdd(first + i, kind == "n"
                            ? new XrefEntry(InUse, parsed, parsedGeneration)
                            : new XrefEntry(Free, 0, parsedGeneration)) && kind != "n")
                    {
                        freed.Add(first + i);
                    }
                }
            }
        }

        /// <summary>Reads a cross-reference stream: fills the entry table and returns the stream dictionary (the trailer).</summary>
        private PdfDictionary ReadXrefStream(int offset, HashSet<int> redefinable)
        {
            var (dictionary, raw) = ReadStreamObject(offset);

            if (dictionary.GetName("/Type") != "/XRef")
            {
                throw new FormatException($"Malformed PDF: expected a cross-reference stream at offset {offset}.");
            }

            var widths = dictionary.GetIntArray("/W");

            if (widths is not { Length: 3 } || widths.Any(w => w is < 0 or > 8))
            {
                throw new FormatException("Malformed PDF: invalid /W in a cross-reference stream.");
            }

            if (!dictionary.TryGetInt("/Size", out var size) || size <= 0)
            {
                throw new FormatException("Malformed PDF: a cross-reference stream has no valid /Size.");
            }

            var index = dictionary.GetIntArray("/Index") ?? [0, size];

            if (index.Length % 2 != 0)
            {
                throw new FormatException("Malformed PDF: invalid /Index in a cross-reference stream.");
            }

            var data = Decode(dictionary, raw);
            var rowLength = widths[0] + widths[1] + widths[2];
            var position = 0;

            for (var pair = 0; pair < index.Length; pair += 2)
            {
                if (index[pair] < 0 || index[pair + 1] < 0 || (long)index[pair] + index[pair + 1] > int.MaxValue - 16)
                {
                    throw new FormatException("Malformed PDF: /Index of a cross-reference stream is out of range.");
                }

                for (var i = 0; i < index[pair + 1]; i++)
                {
                    if (_entries.Count >= PdfLimits.MaxXrefEntries)
                    {
                        throw new FormatException($"Malformed PDF: more than {PdfLimits.MaxXrefEntries} cross-reference entries.");
                    }

                    if (rowLength == 0 || position + rowLength > data.Length)
                    {
                        throw new FormatException("Malformed PDF: a cross-reference stream is shorter than its /Index declares.");
                    }

                    var kind = widths[0] == 0 ? InUse : (int)ReadBigEndian(data, position, widths[0]);
                    var field2 = ReadBigEndian(data, position + widths[0], widths[1]);
                    var field3 = ReadBigEndian(data, position + widths[0] + widths[1], widths[2]);

                    var number = index[pair] + i;
                    var entry = new XrefEntry(kind, field2, (int)Math.Min(field3, int.MaxValue));

                    if (redefinable is not null && redefinable.Contains(number))
                    {
                        _entries[number] = entry; // hybrid file: the table marks these free on purpose
                    }
                    else
                    {
                        _entries.TryAdd(number, entry);
                    }

                    position += rowLength;
                }
            }

            return dictionary;
        }

        private static long ReadBigEndian(byte[] data, int position, int width)
        {
            long value = 0;

            for (var i = 0; i < width; i++)
            {
                value = (value << 8) | data[position + i];
            }

            // 8-byte fields can set the sign bit; no valid offset, generation or object number is that large
            return value < 0 ? long.MaxValue : value;
        }

        private void ReadNewestTrailer(PdfDictionary trailer)
        {
            if (trailer.Contains("/Encrypt"))
            {
                throw new NotSupportedException("Encrypted documents are not supported. Sign the document before encrypting it, or sign an unencrypted copy.");
            }

            Root = ReadRef(trailer, "/Root");

            if (trailer.TryGetRef("/Info", out var info))
            {
                Info = info;
            }

            if (trailer.TryGet("/ID", out var id))
            {
                Id = trailer.Text(id);
            }

            if (!trailer.TryGetInt("/Size", out var size) || size <= 0)
            {
                throw new FormatException("Malformed PDF: the trailer has no valid /Size.");
            }

            Size = size;
        }

        /// <summary>
        /// A trailer's <c>/Size</c> is only a claim. The update must number its new objects above every object the file
        /// really has, or it would overwrite them.
        /// </summary>
        private void FixSize()
        {
            var highest = 0;

            foreach (var number in _entries.Keys)
            {
                highest = Math.Max(highest, number);
            }

            if (highest >= int.MaxValue - 16 || Size >= int.MaxValue - 16)
            {
                throw new FormatException("Malformed PDF: object numbers are too large.");
            }

            Size = Math.Max(Size, highest + 1);
        }

        /// <summary>Decodes a structural stream and charges the result against the document's total budget.</summary>
        private byte[] Decode(PdfDictionary dictionary, byte[] raw)
        {
            var decoded = PdfStreamDecoder.Decode(dictionary, raw);

            _decodedBytes += decoded.Length;

            if (_decodedBytes > PdfLimits.MaxDecodedTotal)
            {
                throw new FormatException($"Malformed PDF: its structural streams decode to more than {PdfLimits.MaxDecodedTotal} bytes in total.");
            }

            return decoded;
        }

        private readonly record struct XrefEntry(int Kind, long Field2, int Field3);

        private sealed record ObjectStream(PdfBytes Data, Dictionary<int, int> Offsets);
    }
}
