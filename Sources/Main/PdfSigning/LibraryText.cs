namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// What a CMS library or the platform says, in the form in which it goes into the text of an error or of an
    /// exception of this library: one line of bounded length.
    /// <para>
    /// Such a text goes to a log or to an answer of the caller, and a library does not keep its messages to one line:
    /// Bouncy Castle puts a whole exception with its stack trace into the message of another one
    /// (<c>TimeStampToken.Validate</c>), and the platform ends a chain status with a line break. A name from a document
    /// goes through <see cref="OneLine"/> too, because its sender chooses the characters.
    /// </para>
    /// </summary>
    internal static class LibraryText
    {
        /// <summary>The longest text that <see cref="OneLine"/> gives, in characters.</summary>
        internal const int MaxLength = 300;

        /// <summary>
        /// The message of <paramref name="exception"/> as one line, and the name of its type when that line is empty.
        /// Never put <c>exception.Message</c> of a library into the text of an error directly.
        /// </summary>
        public static string Of(Exception exception)
        {
            var line = OneLine(exception.Message);

            return line.Length == 0 ? exception.GetType().Name : line;
        }

        /// <summary>
        /// <paramref name="text"/> without white space around it, up to its first control character or line separator,
        /// at most <see cref="MaxLength"/> characters. Empty for <c>null</c>.
        /// </summary>
        public static string OneLine(string? text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var line = text.AsSpan().Trim();
            var end = 0;

            while (end < line.Length && end < MaxLength && !char.IsControl(line[end]) && line[end] is not ('\u2028' or '\u2029'))
            {
                end++;
            }

            // the bound must not cut a character of two code units in half
            if (end > 0 && end < line.Length && char.IsHighSurrogate(line[end - 1]) && char.IsLowSurrogate(line[end]))
            {
                end--;
            }

            return line[..end].TrimEnd().ToString();
        }
    }
}
