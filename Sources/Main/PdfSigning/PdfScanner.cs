using DevOnBike.Heimdall.Exceptions;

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
            var start = Position;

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

            Charge(start);
        }

        /// <summary>
        /// Counts the bytes from <paramref name="start"/> to the position as read. Each loop that moves the position ends with it,
        /// also before an exception that says that the end is missing.
        /// </summary>
        private void Charge(int start) => _data.Budget.Read(Position - start);

        /// <summary>Reads a run of regular characters (a number, keyword, boolean or null).</summary>
        public string ReadToken()
        {
            var start = SkipToken();

            return _data.Latin1(start, Position - start);
        }

        /// <summary>Moves past white space and one run of regular characters. Returns the offset where the run starts.</summary>
        private int SkipToken()
        {
            SkipWhitespace();

            var start = Position;

            SkipRegularCharacters();

            return start;
        }

        private void SkipRegularCharacters()
        {
            var start = Position;

            while (Position < _data.Length && !IsWhitespace(_data[Position]) && !IsDelimiter(_data[Position]))
            {
                Position++;
            }

            Charge(start);
        }

        /// <summary>The bytes from <paramref name="start"/> to <paramref name="end"/> as an integer; null when they are not only digits or exceed <see cref="int"/>.</summary>
        private int? ParseInt(int start, int end)
        {
            if (start == end)
            {
                return null;
            }

            var value = 0L;

            for (var i = start; i < end; i++)
            {
                var digit = _data[i] - '0';

                if (digit is < 0 or > 9)
                {
                    return null;
                }

                value = value * 10 + digit;

                if (value > int.MaxValue)
                {
                    return null;
                }
            }

            return (int)value;
        }

        /// <summary>
        /// Reads an integer at the current position. Null, with the position unchanged, when the token there is
        /// not one.
        /// </summary>
        public int? ReadInt()
        {
            var saved = Position;
            var start = SkipToken();

            if (ParseInt(start, Position) is int value)
            {
                return value;
            }

            Position = saved;

            return null;
        }

        /// <summary>
        /// Reads an integer that is not the start of an indirect reference (<c>12 0 R</c> is rejected). Null, with
        /// the position unchanged, when no such integer is there.
        /// </summary>
        public int? ReadDirectInt()
        {
            var saved = Position;

            if (ReadInt() is not int value)
            {
                return null;
            }

            var afterNumber = Position;

            if (ReadInt() is not null && Peek("R") && IsReferenceEnd(Position + 1))
            {
                Position = saved;

                return null;
            }

            Position = afterNumber;

            return value;
        }

        /// <summary>
        /// Reads <c>number generation R</c> at the current position. Null, with the position unchanged, when no
        /// reference is there.
        /// </summary>
        public PdfRef? ReadRef()
        {
            var saved = Position;

            if (ReadInt() is int number && ReadInt() is int generation && ReadToken() == "R")
            {
                return new PdfRef(number, generation);
            }

            Position = saved;

            return null;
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
            MalformedPdfException.ThrowIfNotFound(!Peek(literal), literal, Position);

            Position += literal.Length;
        }

        /// <summary>
        /// Skips one PDF value starting at the current position and returns the offset just past it.
        /// An integer followed by <c>gen R</c> is consumed as a single indirect reference.
        /// </summary>
        public int SkipValue()
        {
            _data.Budget.Read(PdfLimits.ReadsPerValue); // the delimiters, which no loop counts, and the step itself

            SkipWhitespace();

            MalformedPdfException.ThrowIfEndOfFile(AtEnd);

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
                var start = Position;

                while (Position < _data.Length && _data[Position] != (byte)'>')
                {
                    Position++;
                }

                Charge(start);

                MalformedPdfException.ThrowIfHexStringDoesNotEnd(Position >= _data.Length);

                return ++Position;
            }

            if (b == (byte)'(')
            {
                var depth = 0;
                var start = Position;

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
                        Charge(start);

                        return Position;
                    }
                }

                Charge(start);

                throw MalformedPdfException.StringDoesNotEnd();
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

                        MalformedPdfException.ThrowIfArrayDoesNotEnd(AtEnd);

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

                SkipRegularCharacters();

                return Position;
            }

            var tokenStart = SkipToken();

            MalformedPdfException.ThrowIfUnexpectedByte(tokenStart == Position, Position);

            if (ParseInt(tokenStart, Position) is not null)
            {
                var afterNumber = Position;

                if (ReadInt() is not null)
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

                throw MalformedPdfException.NestedTooDeep();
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

                    MalformedPdfException.ThrowIfNoDictionaryKey(AtEnd || _data[Position] != (byte)'/', Position);

                    var keyStart = Position;
                    SkipValue();

                    var key = _data.Latin1(keyStart, Position - keyStart);

                    SkipWhitespace();

                    var valueStart = Position;
                    var valueEnd = SkipValue();

                    _data.Budget.AddEntry();

                    entries.Add(new PdfEntry(key, valueStart, valueEnd));
                }
            }
            finally
            {
                _nesting--;
            }
        }
    }
}
