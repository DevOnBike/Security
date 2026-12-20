using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Minimal PDF tokenizer: just enough to walk dictionaries, arrays, strings and indirect
    /// references so that a handful of objects can be located and re-emitted.
    /// </summary>
    internal sealed class PdfScanner
    {
        private readonly PdfBytes _data;
        private int _nesting;

        public PdfScanner(byte[] data, int position)
            : this(new PdfBytes(data), position)
        {
        }

        public PdfScanner(PdfBytes data, int position)
        {
            _data = data;
            Position = position;
        }

        public int Position { get; set; }

        public bool AtEnd => Position >= _data.Length;

        public static bool IsWhitespace(byte b) => b is 0 or 9 or 10 or 12 or 13 or 32;

        public static bool IsDelimiter(byte b) => b is (byte)'(' or (byte)')' or (byte)'<' or (byte)'>'
            or (byte)'[' or (byte)']' or (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%';

        public void SkipWhitespace()
        {
            while (Position < _data.Length)
            {
                var b = _data[Position];

                if (IsWhitespace(b))
                {
                    Position++;
                }
                else if (b == (byte)'%')
                {
                    while (Position < _data.Length && _data[Position] != 10 && _data[Position] != 13)
                    {
                        Position++;
                    }
                }
                else
                {
                    break;
                }
            }
        }

        /// <summary>Reads a run of regular characters (a number, keyword, boolean or null).</summary>
        public string ReadToken()
        {
            SkipWhitespace();

            var start = Position;

            while (Position < _data.Length && !IsWhitespace(_data[Position]) && !IsDelimiter(_data[Position]))
            {
                Position++;
            }

            return _data.Latin1(start, Position - start);
        }

        public bool TryReadInt(out int value)
        {
            var saved = Position;
            var token = ReadToken();

            if (token.Length > 0 && int.TryParse(token, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out value))
            {
                return true;
            }

            Position = saved;
            value = 0;

            return false;
        }

        /// <summary>
        /// Reads an integer that is not the start of an indirect reference (<c>12 0 R</c> is rejected).
        /// </summary>
        public bool TryReadDirectInt(out int value)
        {
            var saved = Position;

            if (!TryReadInt(out value))
            {
                return false;
            }

            var afterNumber = Position;

            if (TryReadInt(out _) && Peek("R") && IsReferenceEnd(Position + 1))
            {
                Position = saved;
                value = 0;

                return false;
            }

            Position = afterNumber;

            return true;
        }

        /// <summary>Reads <c>number generation R</c> at the current position.</summary>
        public bool TryReadRef(out PdfRef reference)
        {
            var saved = Position;

            if (TryReadInt(out var number) && TryReadInt(out var generation) && ReadToken() == "R")
            {
                reference = new PdfRef(number, generation);

                return true;
            }

            Position = saved;
            reference = default;

            return false;
        }

        private bool IsReferenceEnd(int index) => index >= _data.Length || IsWhitespace(_data[index]) || IsDelimiter(_data[index]);

        public bool Peek(string literal)
        {
            SkipWhitespace();

            if (Position + literal.Length > _data.Length)
            {
                return false;
            }

            for (var i = 0; i < literal.Length; i++)
            {
                if (_data[Position + i] != literal[i])
                {
                    return false;
                }
            }

            return true;
        }

        public void Expect(string literal)
        {
            if (!Peek(literal))
            {
                throw new FormatException($"Malformed PDF: expected '{literal}' at offset {Position}.");
            }

            Position += literal.Length;
        }

        /// <summary>
        /// Skips one PDF value starting at the current position and returns the offset just past it.
        /// An integer followed by <c>gen R</c> is consumed as a single indirect reference.
        /// </summary>
        public int SkipValue()
        {
            SkipWhitespace();

            if (AtEnd)
            {
                throw new FormatException("Malformed PDF: unexpected end of file.");
            }

            var b = _data[Position];

            if (b == (byte)'<' && Position + 1 < _data.Length && _data[Position + 1] == (byte)'<')
            {
                Position += 2;
                Enter();

                try
                {
                    while (true)
                    {
                        SkipWhitespace();

                        if (Peek(">>"))
                        {
                            Position += 2;

                            return Position;
                        }

                        SkipValue(); // key
                        SkipValue(); // value
                    }
                }
                finally
                {
                    _nesting--;
                }
            }

            if (b == (byte)'<')
            {
                while (Position < _data.Length && _data[Position] != (byte)'>')
                {
                    Position++;
                }

                if (Position >= _data.Length)
                {
                    throw new FormatException("Malformed PDF: unterminated hexadecimal string.");
                }

                return ++Position;
            }

            if (b == (byte)'(')
            {
                var depth = 0;

                while (Position < _data.Length)
                {
                    var c = _data[Position++];

                    if (c == (byte)'\\')
                    {
                        Position++;
                    }
                    else if (c == (byte)'(')
                    {
                        depth++;
                    }
                    else if (c == (byte)')' && --depth == 0)
                    {
                        return Position;
                    }
                }

                throw new FormatException("Malformed PDF: unterminated string.");
            }

            if (b == (byte)'[')
            {
                Position++;
                Enter();

                try
                {
                    while (true)
                    {
                        SkipWhitespace();

                        if (AtEnd)
                        {
                            throw new FormatException("Malformed PDF: unterminated array.");
                        }

                        if (_data[Position] == (byte)']')
                        {
                            return ++Position;
                        }

                        SkipValue();
                    }
                }
                finally
                {
                    _nesting--;
                }
            }

            if (b == (byte)'/')
            {
                Position++;

                while (Position < _data.Length && !IsWhitespace(_data[Position]) && !IsDelimiter(_data[Position]))
                {
                    Position++;
                }

                return Position;
            }

            var token = ReadToken();

            if (token.Length == 0)
            {
                throw new FormatException($"Malformed PDF: unexpected byte at offset {Position}.");
            }

            if (int.TryParse(token, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
            {
                var afterNumber = Position;

                if (TryReadInt(out _))
                {
                    SkipWhitespace();

                    if (Position < _data.Length && _data[Position] == (byte)'R'
                        && (Position + 1 >= _data.Length || IsWhitespace(_data[Position + 1]) || IsDelimiter(_data[Position + 1])))
                    {
                        return ++Position;
                    }
                }

                Position = afterNumber;
            }

            return Position;
        }

        /// <summary>Counts one more level of arrays/dictionaries; the scanner recurses, so the depth must stay bounded.</summary>
        private void Enter()
        {
            if (++_nesting > PdfLimits.MaxNesting)
            {
                _nesting--;

                throw new FormatException($"Malformed PDF: arrays and dictionaries are nested more than {PdfLimits.MaxNesting} levels deep.");
            }
        }

        /// <summary>
        /// Reads a dictionary at the current position and returns its entries as
        /// (name, value start, value end) offsets plus the dictionary's own span.
        /// </summary>
        public PdfDictionary ReadDictionary()
        {
            SkipWhitespace();

            var start = Position;

            Expect("<<");
            Enter();

            try
            {
                var entries = new List<PdfEntry>();

                while (true)
                {
                    SkipWhitespace();

                    if (Peek(">>"))
                    {
                        Position += 2;

                        return new PdfDictionary(_data, start, Position, entries);
                    }

                    if (AtEnd || _data[Position] != (byte)'/')
                    {
                        throw new FormatException($"Malformed PDF: dictionary key expected at offset {Position}.");
                    }

                    var keyStart = Position;
                    SkipValue();

                    var key = _data.Latin1(keyStart, Position - keyStart);

                    SkipWhitespace();

                    var valueStart = Position;
                    var valueEnd = SkipValue();

                    entries.Add(new PdfEntry(key, valueStart, valueEnd));
                }
            }
            finally
            {
                _nesting--;
            }
        }
    }

    internal readonly record struct PdfEntry(string Key, int ValueStart, int ValueEnd);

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

        public bool TryGet(string key, out PdfEntry entry)
        {
            foreach (var candidate in Entries)
            {
                if (candidate.Key == key)
                {
                    entry = candidate;

                    return true;
                }
            }

            entry = default;

            return false;
        }

        public bool Contains(string key) => TryGet(key, out _);

        /// <summary>The dictionary's own source text (Latin-1, one char per byte).</summary>
        public string Text() => Data.Latin1(Start, End - Start);

        /// <summary>The source text of one entry's value.</summary>
        public string Text(PdfEntry entry) => Data.Latin1(entry.ValueStart, entry.ValueEnd - entry.ValueStart);

        /// <summary>Reads the entry as a direct integer; false when absent or not a plain integer.</summary>
        public bool TryGetInt(string key, out int value)
        {
            value = 0;

            return TryGet(key, out var entry) && new PdfScanner(Data, entry.ValueStart).TryReadDirectInt(out value);
        }

        /// <summary>Reads the entry as an indirect reference; false when absent or not a reference.</summary>
        public bool TryGetRef(string key, out PdfRef reference)
        {
            reference = default;

            return TryGet(key, out var entry) && new PdfScanner(Data, entry.ValueStart).TryReadRef(out reference);
        }

        /// <summary>Reads the entry as a direct array of integers; null when absent or malformed.</summary>
        public int[] GetIntArray(string key)
        {
            if (!TryGet(key, out var entry))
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
                if (!scanner.TryReadDirectInt(out var value))
                {
                    return null;
                }

                values.Add(value);
            }

            return [.. values];
        }

        /// <summary>The name value of an entry such as <c>/Type /XRef</c>, or null.</summary>
        public string GetName(string key)
        {
            if (!TryGet(key, out var entry) || Data[entry.ValueStart] != (byte)'/')
            {
                return null;
            }

            return Text(entry);
        }
    }
}
