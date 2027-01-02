using System.Globalization;
using System.Runtime.ExceptionServices;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.PdfSigning
{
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

        private readonly Dictionary<int, XrefEntry> _entries = new(ObjectNumberComparer.Instance);
        private readonly Dictionary<int, ObjectStream> _objectStreams = new(ObjectNumberComparer.Instance);
        private readonly Dictionary<int, ExceptionDispatchInfo> _refusedObjectStreams = new(ObjectNumberComparer.Instance);
        private readonly Dictionary<int, PdfObject> _objects = new(ObjectNumberComparer.Instance);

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
        public string? Id { get; private set; }

        public static PdfStructure Parse(byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);

            return Parse(new PdfBytes(data));
        }

        public static PdfStructure Parse(PdfBytes data)
        {
            ArgumentNullException.ThrowIfNull(data);

            var head = data.ToArray(0, Math.Min(data.Length, 1024));

            MalformedPdfException.ThrowIfNoHeader(head.AsSpan().IndexOf("%PDF-"u8) < 0);

            var tailStart = Math.Max(0, data.Length - 2048);
            var marker = data.ToArray(tailStart, data.Length - tailStart).AsSpan().LastIndexOf("startxref"u8);

            MalformedPdfException.ThrowIfNoStartXref(marker < 0);

            var structure = new PdfStructure(data);
            var scanner = new PdfScanner(data, tailStart + marker + "startxref".Length);

            if (scanner.ReadInt() is not int startXref || startXref <= 0 || startXref >= data.Length)
            {
                throw MalformedPdfException.InvalidStartXref();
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

            MalformedPdfException.ThrowIfNoDictionary(!scanner.Peek("<<"), reference.Number);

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

            MalformedPdfException.ThrowIfNoArray(!scanner.Peek("["), reference.Number);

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
                MalformedPdfException.ThrowIfArrayDoesNotEnd(scanner.AtEnd);

                if (scanner.ReadRef() is not PdfRef reference)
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
            if (dictionary.Find(key) is not PdfEntry entry)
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
        public PdfDictionary? ReadDictionaryValue(PdfDictionary owner, string key)
        {
            if (owner.Find(key) is not PdfEntry entry)
            {
                return null;
            }

            if (owner.GetRef(key) is PdfRef reference)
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

            if (owner.Find(key) is not PdfEntry entry)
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
                MalformedPdfException.ThrowIfArrayDoesNotEnd(scanner.AtEnd);

                if (scanner.Peek("<<"))
                {
                    result.Add(scanner.ReadDictionary());
                }
                else if (scanner.ReadRef() is PdfRef reference)
                {
                    result.Add(ReadObject(reference).Dictionary);
                }
                else
                {
                    scanner.SkipValue();
                }

                MalformedPdfException.ThrowIfTooManyDictionaries(result.Count > 64);
            }

            return result;
        }

        /// <summary>
        /// Fully qualified names (<c>parent.child</c>) of the existing form fields, read best-effort: unreadable fields are
        /// skipped. Used to choose a free signature field name. A name longer than <paramref name="maxLength"/> is left
        /// out: the caller looks for no name of that length, and a form can make long names out of a few bytes.
        /// </summary>
        public HashSet<string> ReadFieldNames(PdfDictionary acroForm, int maxLength) =>
            ReadFields(acroForm).Select(field => field.Name).Where(name => name.Length > 0 && name.Length <= maxLength).ToHashSet(StringComparer.Ordinal);

        /// <summary>
        /// Signature fields (<c>/FT /Sig</c>, inherited from parents) of the form with their signature
        /// dictionaries (<c>/V</c>); fields that are not signed yet are skipped.
        /// </summary>
        public List<(string FieldName, PdfDictionary Signature)> ReadSignatures(PdfDictionary acroForm)
        {
            var signatures = new List<(string, PdfDictionary)>();

            foreach (var field in ReadFields(acroForm))
            {
                if (field.Type == "/Sig" && ReadOrSkip(() => ReadDictionaryValue(field.Dictionary, "/V")) is { } signature)
                {
                    signatures.Add((field.Name, signature));

                    MalformedPdfException.ThrowIfTooManySignatures(signatures.Count > PdfLimits.MaxSignatures);
                }
            }

            return signatures;
        }

        /// <summary>
        /// The fields of the form in document order, each parent before its kids. An unreadable field is skipped. A form with
        /// more than <see cref="PdfLimits.MaxFormFields"/> fields is refused and never read in part: the answer "no signatures"
        /// would hide that some fields were not read.
        /// </summary>
        private IEnumerable<FormField> ReadFields(PdfDictionary acroForm)
        {
            var seen = new HashSet<int>(ObjectNumberComparer.Instance); // each field object once: no cycles, and a huge /Kids array is parsed once, not once per reference
            var open = new Stack<(PdfRef Field, string Prefix, string? Type)>(); // not recursive, so the depth of a form needs no limit
            var listed = 0;

            void Open(PdfDictionary owner, string key, string prefix, string? type)
            {
                var fields = ReadOrSkip(() => ReadReferenceArray(owner, key)) ?? [];

                listed += fields.Count;

                MalformedPdfException.ThrowIfTooManyFields(listed > PdfLimits.MaxFormFields);

                for (var i = fields.Count - 1; i >= 0; i--)
                {
                    open.Push((fields[i], prefix, type));
                }
            }

            Open(acroForm, "/Fields", string.Empty, null);

            while (open.TryPop(out var next))
            {
                if (seen.Add(next.Field.Number) && ReadOrSkip(() => ReadField(next.Field, next.Prefix, next.Type)) is { } field)
                {
                    Open(field.Dictionary, "/Kids", field.Name, field.Type);

                    yield return field;
                }
            }
        }

        private FormField ReadField(PdfRef reference, string prefix, string? inheritedType)
        {
            var field = ReadObject(reference).Dictionary;
            var type = field.GetName("/FT") ?? inheritedType;

            return field.Find("/T") is PdfEntry title && PdfText.Decode(field.Text(title)) is { } partial
                ? new FormField(Join(prefix, partial), type, field)
                : new FormField(prefix, type, field);
        }

        /// <summary>What <paramref name="read"/> gives; null when that part of the document is damaged.</summary>
        private T? ReadOrSkip<T>(Func<T?> read) where T : class
        {
            try
            {
                return read();
            }
            catch (Exception exception) when (CanSkip(exception))
            {
                Data.Budget.Read(PdfLimits.ReadsPerSkip);

                return null;
            }
        }

        /// <summary>
        /// A damaged part is skipped; a document that has no work left is refused. Without the second rule each further
        /// reference would cost an exception, and the answer "no signatures" would hide that most of the fields were not read.
        /// </summary>
        private bool CanSkip(Exception exception) => exception is FormatException or NotSupportedException && !Data.Budget.IsSpent;

        /// <summary>
        /// The full name of a field. Each kid repeats the name of its parent, so a long name costs its length for each kid:
        /// the copy is counted as read.
        /// </summary>
        private string Join(string prefix, string partial)
        {
            if (prefix.Length == 0)
            {
                return partial;
            }

            Data.Budget.Read(prefix.Length);

            return prefix + "." + partial;
        }

        private (PdfBytes Data, int Position, PdfRef Reference) LocateBody(PdfRef reference)
        {
            MalformedPdfException.ThrowIfNotInUse(!_entries.TryGetValue(reference.Number, out var entry) || entry.Kind == Free, reference.Number);

            if (entry.Kind == Compressed)
            {
                MalformedPdfException.ThrowIfInvalidObjectStream(entry.Field2 is < 0 or > int.MaxValue, reference.Number);

                var (streamData, offset) = LocateCompressed(reference, (int)entry.Field2);

                return (streamData, offset, new PdfRef(reference.Number, 0));
            }

            MalformedPdfException.ThrowIfUnknownEntryType(entry.Kind != InUse, reference.Number, entry.Kind);

            MalformedPdfException.ThrowIfOutsideTheFile(entry.Field2 < 0 || entry.Field2 >= Data.Length, reference.Number);

            var position = (int)entry.Field2;
            var scanner = new PdfScanner(Data, position);

            if (scanner.ReadInt() is not int number || scanner.ReadInt() is not int generation || scanner.ReadToken() != "obj")
            {
                throw MalformedPdfException.NoObjectHeader(position);
            }

            MalformedPdfException.ThrowIfOtherObject(number != reference.Number, reference.Number, number);

            return (Data, scanner.Position, new PdfRef(number, generation));
        }

        public PdfRef ReadRef(PdfDictionary dictionary, string key)
        {
            if (dictionary.GetRef(key) is not PdfRef reference)
            {
                throw MalformedPdfException.NoReference(key);
            }

            return reference;
        }

        /// <summary>The first leaf page of the page tree.</summary>
        public PdfObject FindFirstPage(PdfRef pagesRoot) => FindPage(pagesRoot, 0);

        /// <summary>
        /// Finds the leaf page at the zero-based <paramref name="index"/> in document order.
        /// Throws <see cref="ArgumentOutOfRangeException"/> when the document has fewer pages.
        /// </summary>
        public PdfObject FindPage(PdfRef pagesRoot, int index)
        {
            var budget = 100000;
            var remaining = index;
            var root = ReadObject(pagesRoot);
            var found = Descend(root, ref remaining, ref budget, 0);

            MalformedPdfException.ThrowIfNoPage(found is null && index == 0);

            if (found is null)
            {
                throw new ArgumentOutOfRangeException(nameof(index), index + 1,
                    "The document has fewer pages than the requested page number.");
            }

            return found;
        }

        private PdfObject? Descend(PdfObject node, ref int remaining, ref int budget, int depth)
        {
            MalformedPdfException.ThrowIfPageTreeIsTooLarge(--budget < 0 || depth > 64);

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
                if (child.Dictionary.Contains("/Kids") && child.Dictionary.GetInt("/Count") is int count && count >= 0 && remaining >= count)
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
            // a refused stream is decoded once, and each object in it gives the same answer
            if (_refusedObjectStreams.TryGetValue(streamNumber, out var refusal))
            {
                refusal.Throw();
            }

            if (!_objectStreams.TryGetValue(streamNumber, out var stream))
            {
                try
                {
                    stream = LoadObjectStream(streamNumber);
                }
                catch (Exception exception) when (exception is FormatException or NotSupportedException)
                {
                    _refusedObjectStreams[streamNumber] = ExceptionDispatchInfo.Capture(exception);

                    throw;
                }

                _objectStreams[streamNumber] = stream;
            }

            MalformedPdfException.ThrowIfNotInObjectStream(!stream.Offsets.TryGetValue(reference.Number, out var offset), reference.Number, streamNumber);

            return (stream.Data, offset);
        }

        private ObjectStream LoadObjectStream(int number)
        {
            MalformedPdfException.ThrowIfObjectStreamIsNotInUse(!_entries.TryGetValue(number, out var entry) || entry.Kind != InUse, number);

            MalformedPdfException.ThrowIfObjectStreamIsOutsideTheFile(entry.Field2 < 0 || entry.Field2 >= Data.Length, number);

            var (dictionary, raw) = ReadStreamObject((int)entry.Field2, number);

            MalformedPdfException.ThrowIfNoObjectStream(dictionary.GetName("/Type") != "/ObjStm", number);

            if (dictionary.GetInt("/N") is not int count || dictionary.GetInt("/First") is not int first || count < 0 || first < 0)
            {
                throw MalformedPdfException.ObjectStreamWithoutCount(number);
            }

            var data = new PdfBytes(PdfStreamDecoder.Decode(dictionary, raw), Data.Budget);

            // every header entry is at least "n o " (4 bytes), so a larger /N is a lie
            MalformedPdfException.ThrowIfObjectStreamHoldsLess(count > data.Length / 4 + 1 || first > data.Length, number);

            var header = new PdfScanner(data, 0);
            var offsets = new Dictionary<int, int>(ObjectNumberComparer.Instance); // not sized by the count, which is a claim of the file

            for (var i = 0; i < count; i++)
            {
                if (header.ReadInt() is not int objectNumber || header.ReadInt() is not int relative || (long)first + relative > data.Length)
                {
                    throw MalformedPdfException.DamagedObjectStreamHeader(number);
                }

                // an object that the cross-reference table does not know is never asked for
                if (_entries.ContainsKey(objectNumber))
                {
                    offsets.TryAdd(objectNumber, first + relative);
                }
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

            if (scanner.ReadInt() is not int number || scanner.ReadInt() is null || scanner.ReadToken() != "obj")
            {
                throw MalformedPdfException.NoObjectHeader(offset);
            }

            MalformedPdfException.ThrowIfOtherObject(expectedNumber is { } expected && number != expected, expectedNumber, number);

            var dictionary = scanner.ReadDictionary();

            MalformedPdfException.ThrowIfNoStream(scanner.ReadToken() != "stream", number);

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

            if (dictionary.GetInt("/Length") is int declared && declared >= 0 && (long)position + declared <= Data.Length
                && new PdfScanner(Data, position + declared).Peek("endstream"))
            {
                length = declared;
            }
            else
            {
                // /Length is an indirect reference or wrong: fall back to locating endstream.
                var end = Data.IndexOf("endstream"u8, position);

                MalformedPdfException.ThrowIfStreamDoesNotEnd(end < 0, number);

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

            MalformedPdfException.ThrowIfRawStreamIsTooLarge(length > PdfLimits.MaxRawStream, number);

            Data.Budget.Read(length); // the copy

            return (dictionary, Data.ToArray(position, length));
        }

        private void ReadXrefChain(int offset)
        {
            var visited = new HashSet<int>(ObjectNumberComparer.Instance);
            var newest = true;

            while (true)
            {
                MalformedPdfException.ThrowIfXrefIsCyclic(!visited.Add(offset));

                PdfDictionary trailer;
                var isStream = false;
                var scanner = new PdfScanner(Data, offset);

                if (scanner.Peek("xref"))
                {
                    scanner.Expect("xref");

                    var freedHere = ReadClassicSubsections(scanner);

                    scanner.Expect("trailer");

                    trailer = scanner.ReadDictionary();

                    if (trailer.GetInt("/XRefStm") is int hybrid)
                    {
                        // Hybrid-reference file: the stream supplements the table and takes precedence over /Prev.
                        MalformedPdfException.ThrowIfInvalidXrefStm(hybrid <= 0 || hybrid >= Data.Length || !visited.Add(hybrid));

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

                if (!trailer.Contains("/Prev"))
                {
                    return;
                }

                if (trailer.GetInt("/Prev") is not int previous || previous <= 0 || previous >= Data.Length)
                {
                    throw MalformedPdfException.InvalidPrev();
                }

                offset = previous;
            }
        }

        /// <summary>Reads the table's subsections; returns the object numbers it lists as free (a hybrid file's stream may redefine those).</summary>
        private HashSet<int> ReadClassicSubsections(PdfScanner scanner)
        {
            var freed = new HashSet<int>(ObjectNumberComparer.Instance);

            while (true)
            {
                scanner.SkipWhitespace();

                if (scanner.Peek("trailer"))
                {
                    return freed;
                }

                if (scanner.ReadInt() is not int first || scanner.ReadInt() is not int count)
                {
                    throw MalformedPdfException.NoXrefSubsection(scanner.Position);
                }

                MalformedPdfException.ThrowIfXrefSubsectionIsOutOfRange((long)first + count > int.MaxValue - 16);

                for (var i = 0; i < count; i++)
                {
                    var entryOffset = scanner.ReadToken();
                    var generation = scanner.ReadToken();
                    var kind = scanner.ReadToken();

                    if (!long.TryParse(entryOffset, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                        || !int.TryParse(generation, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedGeneration))
                    {
                        throw MalformedPdfException.InvalidXrefEntry();
                    }

                    MalformedPdfException.ThrowIfTooManyXrefEntries(_entries.Count >= PdfLimits.MaxXrefEntries);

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
        private PdfDictionary ReadXrefStream(int offset, HashSet<int>? redefinable)
        {
            var (dictionary, raw) = ReadStreamObject(offset);

            MalformedPdfException.ThrowIfNoXrefStream(dictionary.GetName("/Type") != "/XRef", offset);

            var widths = dictionary.GetIntArray("/W");

            MalformedPdfException.ThrowIfInvalidWidths(widths is not { Length: 3 } || widths.Any(w => w is < 0 or > 8));

            if (dictionary.GetInt("/Size") is not int size || size <= 0)
            {
                throw MalformedPdfException.XrefStreamWithoutSize();
            }

            var index = dictionary.GetIntArray("/Index") ?? [0, size];

            MalformedPdfException.ThrowIfInvalidIndex(index.Length % 2 != 0);

            var data = PdfStreamDecoder.Decode(dictionary, raw);
            var rowLength = widths[0] + widths[1] + widths[2];
            var position = 0;

            for (var pair = 0; pair < index.Length; pair += 2)
            {
                MalformedPdfException.ThrowIfIndexIsOutOfRange(index[pair] < 0 || index[pair + 1] < 0 || (long)index[pair] + index[pair + 1] > int.MaxValue - 16);

                for (var i = 0; i < index[pair + 1]; i++)
                {
                    MalformedPdfException.ThrowIfTooManyXrefEntries(_entries.Count >= PdfLimits.MaxXrefEntries);

                    MalformedPdfException.ThrowIfXrefStreamIsShort(rowLength == 0 || position + rowLength > data.Length);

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
            UnsupportedPdfException.ThrowIfEncrypted(trailer.Contains("/Encrypt"));

            Root = ReadRef(trailer, "/Root");

            if (trailer.GetRef("/Info") is PdfRef info)
            {
                Info = info;
            }

            if (trailer.Find("/ID") is PdfEntry id)
            {
                Id = trailer.Text(id);
            }

            if (trailer.GetInt("/Size") is not int size || size <= 0)
            {
                throw MalformedPdfException.TrailerWithoutSize();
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

            MalformedPdfException.ThrowIfObjectNumbersAreTooLarge(highest >= int.MaxValue - 16 || Size >= int.MaxValue - 16);

            Size = Math.Max(Size, highest + 1);
        }
    }
}
