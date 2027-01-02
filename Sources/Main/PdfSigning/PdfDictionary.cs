namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>The entries of one dictionary of a PDF, as offsets into the bytes that it was read from.</summary>
    internal sealed class PdfDictionary
    {
        public PdfDictionary(PdfBytes data, int start, int end, List<PdfEntry> entries)
        {
            Data = data;
            Start = start;
            End = end;
            Entries = entries;
        }

        /// <summary>The buffer every offset of this dictionary refers to (the file, or a decoded object stream).</summary>
        public PdfBytes Data { get; }

        /// <summary>Offset of the opening <c>&lt;&lt;</c>.</summary>
        public int Start { get; }

        /// <summary>Offset just past the closing <c>&gt;&gt;</c>.</summary>
        public int End { get; }

        public List<PdfEntry> Entries { get; }

        /// <summary>
        /// The first entry with the key; null when the dictionary has none. The entries that the search looks at are counted as
        /// read: a dictionary can have millions of them, and a page tree can name it thousands of times.
        /// </summary>
        public PdfEntry? Find(string key)
        {
            for (var i = 0; i < Entries.Count; i++)
            {
                if (Entries[i].Key == key)
                {
                    Data.Budget.Read(i + 1);

                    return Entries[i];
                }
            }

            Data.Budget.Read(Entries.Count);

            return null;
        }

        public bool Contains(string key) => Find(key) is not null;

        /// <summary>The dictionary's own source text (Latin-1, one char per byte).</summary>
        public string Text() => Data.Latin1(Start, End - Start);

        /// <summary>The source text of one entry's value. The copy is counted as read.</summary>
        public string Text(PdfEntry entry)
        {
            Data.Budget.Read(entry.ValueEnd - entry.ValueStart);

            return Data.Latin1(entry.ValueStart, entry.ValueEnd - entry.ValueStart);
        }

        /// <summary>Reads the entry as a direct integer; null when absent or not a plain integer.</summary>
        public int? GetInt(string key) =>
            Find(key) is PdfEntry entry ? new PdfScanner(Data, entry.ValueStart).ReadDirectInt() : null;

        /// <summary>Reads the entry as an indirect reference; null when absent or not a reference.</summary>
        public PdfRef? GetRef(string key) =>
            Find(key) is PdfEntry entry ? new PdfScanner(Data, entry.ValueStart).ReadRef() : null;

        /// <summary>Reads the entry as a direct array of integers; null when absent or malformed.</summary>
        public int[]? GetIntArray(string key)
        {
            if (Find(key) is not PdfEntry entry)
            {
                return null;
            }

            var scanner = new PdfScanner(Data, entry.ValueStart);

            if (!scanner.Peek("["))
            {
                return null;
            }

            scanner.Position++;

            var values = new List<int>();

            while (!scanner.Peek("]"))
            {
                if (scanner.ReadDirectInt() is not int value)
                {
                    return null;
                }

                values.Add(value);
            }

            return [.. values];
        }

        /// <summary>The name value of an entry such as <c>/Type /XRef</c>, or null.</summary>
        public string? GetName(string key)
        {
            if (Find(key) is not PdfEntry entry || Data[entry.ValueStart] != (byte)'/')
            {
                return null;
            }

            return Text(entry);
        }
    }
}
