using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>Decoding of PDF string tokens (literal <c>(...)</c> and hexadecimal <c>&lt;...&gt;</c>).</summary>
    internal static class PdfText
    {
        /// <summary>
        /// Decodes the source text of a PDF string. UTF-16 (byte order mark) is honoured, anything else is read as Latin-1,
        /// which is exact for the ASCII names used in practice. Returns null when the token is not a string.
        /// </summary>
        public static string? Decode(string token)
        {
            token = token.Trim();

            if (token.Length < 2)
            {
                return null;
            }

            byte[] bytes;

            if (token[0] == '(' && token[^1] == ')')
            {
                bytes = DecodeLiteral(token.AsSpan(1, token.Length - 2));
            }
            else if (token[0] == '<' && token[^1] == '>')
            {
                var hex = new StringBuilder();

                foreach (var c in token.AsSpan(1, token.Length - 2))
                {
                    if (!char.IsWhiteSpace(c))
                    {
                        hex.Append(c);
                    }
                }

                if (hex.Length % 2 != 0)
                {
                    hex.Append('0');
                }

                try
                {
                    bytes = Convert.FromHexString(hex.ToString());
                }
                catch (FormatException)
                {
                    return null;
                }
            }
            else
            {
                return null;
            }

            if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            {
                return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
            }

            if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            {
                return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
            }

            return Encoding.Latin1.GetString(bytes);
        }

        private static byte[] DecodeLiteral(ReadOnlySpan<char> text)
        {
            var bytes = new List<byte>(text.Length);

            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];

                if (c != '\\' || i + 1 >= text.Length)
                {
                    bytes.Add((byte)c);

                    continue;
                }

                c = text[++i];

                switch (c)
                {
                    case 'n': bytes.Add(10); break;
                    case 'r': bytes.Add(13); break;
                    case 't': bytes.Add(9); break;
                    case 'b': bytes.Add(8); break;
                    case 'f': bytes.Add(12); break;
                    case '\r':
                        if (i + 1 < text.Length && text[i + 1] == '\n')
                        {
                            i++;
                        }

                        break;
                    case '\n': break;
                    case >= '0' and <= '7':
                        var value = c - '0';

                        for (var digits = 1; digits < 3 && i + 1 < text.Length && text[i + 1] is >= '0' and <= '7'; digits++)
                        {
                            value = value * 8 + (text[++i] - '0');
                        }

                        bytes.Add((byte)value);

                        break;
                    default: bytes.Add((byte)c); break;
                }
            }

            return [.. bytes];
        }
    }
}
