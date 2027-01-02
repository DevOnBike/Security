using System.Globalization;
using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>Builds the appearance stream (a Form XObject) of a visible signature.</summary>
    internal static class PdfAppearanceWriter
    {
        // rough average advance of Helvetica text, in em; deliberately on the wide side so lines never overflow
        private const double AverageGlyphWidth = 0.54;
        private const double Leading = 1.2;
        private const double Padding = 3;

        public static string DefaultText(string signerName, DateTimeOffset time, string? reason, string? location)
        {
            var lines = new List<string>();

            lines.Add(string.IsNullOrWhiteSpace(signerName) ? "Digitally signed" : "Digitally signed by " + signerName);
            lines.Add("Date: " + time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC");

            if (!string.IsNullOrWhiteSpace(reason))
            {
                lines.Add("Reason: " + reason);
            }

            if (!string.IsNullOrWhiteSpace(location))
            {
                lines.Add("Location: " + location);
            }

            return string.Join('\n', lines);
        }

        /// <summary>The complete indirect-object body (dictionary and stream) for the appearance.</summary>
        public static string Build(PdfSignatureAppearance appearance, string text)
        {
            var width = appearance.Width;
            var height = appearance.Height;
            var (size, lines) = Fit(text, appearance.FontSize, width - 2 * Padding, height - 2 * Padding);

            var content = new StringBuilder();

            content.Append("q\n");

            if (appearance.Border)
            {
                content.Append("0.5 w 0 G 0.25 0.25 ").Append(Number(width - 0.5)).Append(' ').Append(Number(height - 0.5)).Append(" re S\n");
            }

            content.Append("BT\n0 g\n/F1 ").Append(Number(size)).Append(" Tf\n").Append(Number(size * Leading)).Append(" TL\n")
                .Append(Number(Padding)).Append(' ').Append(Number(height - Padding - size)).Append(" Td\n");

            foreach (var line in lines)
            {
                content.Append(Literal(line)).Append(" Tj T*\n");
            }

            content.Append("ET\nQ");

            var stream = content.ToString();

            return "<< /Type /XObject /Subtype /Form /FormType 1 /BBox [0 0 " + Number(width) + " " + Number(height) + "]" +
                   " /Resources << /ProcSet [/PDF /Text] /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> >> >>" +
                   " /Length " + stream.Length.ToString(CultureInfo.InvariantCulture) + " >>\nstream\n" + stream + "\nendstream";
        }

        /// <summary>
        /// Largest font size (not above <paramref name="maxSize"/>, not below 4) at which the wrapped text fits the box;
        /// at 4 pt, lines that still do not fit are dropped.
        /// </summary>
        private static (double Size, List<string> Lines) Fit(string text, double maxSize, double width, double height)
        {
            var paragraphs = Fold(text).Split('\n');

            for (var size = maxSize; size >= 4; size -= 0.5)
            {
                var capacity = Math.Max(1, (int)(width / (size * AverageGlyphWidth)));
                var lines = Wrap(paragraphs, capacity);

                if (lines.Count * size * Leading <= height)
                {
                    return (size, lines);
                }
            }

            var smallCapacity = Math.Max(1, (int)(width / (4 * AverageGlyphWidth)));
            var all = Wrap(paragraphs, smallCapacity);
            var fitting = Math.Max(1, (int)(height / (4 * Leading)));

            return (4, all.Take(fitting).ToList());
        }

        private static List<string> Wrap(string[] paragraphs, int capacity)
        {
            var lines = new List<string>();

            foreach (var paragraph in paragraphs)
            {
                var current = new StringBuilder();

                foreach (var word in paragraph.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    var remaining = word;

                    // a single word longer than a line is hard-broken
                    while (remaining.Length > capacity)
                    {
                        if (current.Length > 0)
                        {
                            lines.Add(current.ToString());
                            current.Clear();
                        }

                        lines.Add(remaining[..capacity]);
                        remaining = remaining[capacity..];
                    }

                    if (current.Length > 0 && current.Length + 1 + remaining.Length > capacity)
                    {
                        lines.Add(current.ToString());
                        current.Clear();
                    }

                    if (current.Length > 0)
                    {
                        current.Append(' ');
                    }

                    current.Append(remaining);
                }

                lines.Add(current.ToString());
            }

            return lines;
        }

        /// <summary>
        /// Maps text to what WinAnsi (the encoding of the font) can show: Latin-1 letters stay, the euro sign stays,
        /// other letters fall back to their unaccented base letter, everything else becomes '?'.
        /// </summary>
        internal static string Fold(string text)
        {
            var result = new StringBuilder(text.Length);

            foreach (var rune in text.EnumerateRunes())
            {
                var value = rune.Value;

                if (value is '\n' or ' ' || (value >= 0x20 && value < 0x7F) || (value >= 0xA0 && value <= 0xFF) || value == 0x20AC)
                {
                    result.Append(rune.ToString());

                    continue;
                }

                if (value == '\r' || value == '\t')
                {
                    result.Append(value == '\r' ? '\n' : ' ');

                    continue;
                }

                if (SpecialFolds.TryGetValue(value, out var replacement))
                {
                    result.Append(replacement);

                    continue;
                }

                var decomposed = rune.ToString().Normalize(NormalizationForm.FormD);
                var folded = new StringBuilder();

                foreach (var c in decomposed)
                {
                    if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark && c < 0x7F && c >= 0x20)
                    {
                        folded.Append(c);
                    }
                }

                result.Append(folded.Length > 0 ? folded.ToString() : "?");
            }

            // Windows-style line breaks collapsed above can leave "\n\n"; harmless, blank lines are legitimate
            return result.ToString();
        }

        /// <summary>A PDF literal string in WinAnsi: ASCII as is (escaped), everything else as octal escapes.</summary>
        internal static string Literal(string folded)
        {
            var builder = new StringBuilder("(");

            foreach (var rune in folded.EnumerateRunes())
            {
                var value = rune.Value;

                if (value == 0x20AC)
                {
                    builder.Append("\\200"); // euro sign in WinAnsi
                }
                else if (value is '\\' or '(' or ')')
                {
                    builder.Append('\\').Append((char)value);
                }
                else if (value >= 0x20 && value < 0x7F)
                {
                    builder.Append((char)value);
                }
                else if (value >= 0xA0 && value <= 0xFF)
                {
                    builder.Append('\\').Append(Convert.ToString(value, 8).PadLeft(3, '0'));
                }
                else
                {
                    builder.Append('?');
                }
            }

            return builder.Append(')').ToString();
        }

        internal static string Number(double value) => Math.Round(value, 2).ToString("0.##", CultureInfo.InvariantCulture);

        // letters that do not decompose into base letter + accent
        private static readonly Dictionary<int, string> SpecialFolds = new()
        {
            ['ł'] = "l", ['Ł'] = "L", ['đ'] = "d", ['Đ'] = "D", ['ħ'] = "h", ['Ħ'] = "H", ['ı'] = "i", ['ŀ'] = "l", ['Ŀ'] = "L",
            ['œ'] = "oe", ['Œ'] = "OE", ['ĳ'] = "ij", ['Ĳ'] = "IJ", ['ŋ'] = "n", ['Ŋ'] = "N", ['ŧ'] = "t", ['Ŧ'] = "T",
            ['–'] = "-", ['—'] = "-", ['‘'] = "'", ['’'] = "'", ['“'] = "\"", ['”'] = "\"", ['…'] = "...", ['•'] = "*"
        };
    }
}
