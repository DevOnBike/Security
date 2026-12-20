using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Minimal PDF tokenizer: just enough to walk dictionaries, arrays, strings and indirect
    /// references so that a handful of objects can be located and re-emitted.
    /// </summary>
    internal sealed class PdfScanner
    {
        private readonly byte[] _data;

        public PdfScanner(byte[] data, int position)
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

            return Encoding.Latin1.GetString(_data, start, Position - start);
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

            if (b == (byte)'<')
            {
                while (Position < _data.Length && _data[Position] != (byte)'>')
                {
                    Position++;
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

        /// <summary>
        /// Reads a dictionary at the current position and returns its entries as
        /// (name, value start, value end) offsets plus the dictionary's own span.
        /// </summary>
        public PdfDictionary ReadDictionary()
        {
            SkipWhitespace();

            var start = Position;

            Expect("<<");

            var entries = new List<PdfEntry>();

            while (true)
            {
                SkipWhitespace();

                if (Peek(">>"))
                {
                    Position += 2;

                    return new PdfDictionary(start, Position, entries);
                }

                if (AtEnd || _data[Position] != (byte)'/')
                {
                    throw new FormatException($"Malformed PDF: dictionary key expected at offset {Position}.");
                }

                var keyStart = Position;
                SkipValue();

                var key = Encoding.Latin1.GetString(_data, keyStart, Position - keyStart);

                SkipWhitespace();

                var valueStart = Position;
                var valueEnd = SkipValue();

                entries.Add(new PdfEntry(key, valueStart, valueEnd));
            }
        }
    }

    internal readonly record struct PdfEntry(string Key, int ValueStart, int ValueEnd);

    internal sealed class PdfDictionary
    {
        public PdfDictionary(int start, int end, List<PdfEntry> entries)
        {
            Start = start;
            End = end;
            Entries = entries;
        }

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
    }
}
