namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Makes a signature visible: a rectangle with text on one page (<see cref="PdfSigningOptions.Appearance"/>).
    /// <para>
    /// The text is set in the standard font Helvetica (WinAnsi), which every viewer has but which is not embedded and
    /// has no Central European letters: characters outside WinAnsi are folded to their base letter
    /// (<c>ł</c> becomes <c>l</c>, <c>ś</c> becomes <c>s</c>) and anything else becomes <c>?</c>. Letters such as <c>ó</c> or <c>é</c> are kept.
    /// The appearance is therefore not PDF/A-conformant (PDF/A requires embedded fonts); the signature itself is unaffected.
    /// </para>
    /// <para>
    /// The rectangle is in the page's default user space (points, origin bottom left). A page <c>/Rotate</c> is not compensated.
    /// </para>
    /// </summary>
    public sealed class PdfSignatureAppearance
    {
        /// <summary>1-based page the signature is placed on.</summary>
        public int PageNumber { get; init; } = 1;

        /// <summary>Left edge of the rectangle, in points.</summary>
        public double X { get; init; } = 36;

        /// <summary>Bottom edge of the rectangle, in points.</summary>
        public double Y { get; init; } = 36;

        /// <summary>Width of the rectangle, in points.</summary>
        public double Width { get; init; } = 240;

        /// <summary>Height of the rectangle, in points.</summary>
        public double Height { get; init; } = 64;

        /// <summary>
        /// Text to show; lines are separated by <c>\n</c>. By default: who signed, when (UTC), and the reason and
        /// location when given. Long lines are wrapped.
        /// </summary>
        public string? Text { get; init; }

        /// <summary>Largest font size in points; the text is shrunk (down to 4 pt) until it fits the rectangle.</summary>
        public double FontSize { get; init; } = 9;

        /// <summary>Draw a thin border around the rectangle.</summary>
        public bool Border { get; init; } = true;

        /// <summary>Largest coordinate or size accepted, in points; viewers do not cope with numbers beyond this range.</summary>
        private const double MaxCoordinate = 100_000;

        internal void Validate()
        {
            if (PageNumber < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(PageNumber), PageNumber, "PageNumber is 1-based.");
            }

            if (!double.IsFinite(X) || !double.IsFinite(Y) || !double.IsFinite(Width) || !double.IsFinite(Height) || Width < 20 || Height < 10
                || Math.Abs(X) > MaxCoordinate || Math.Abs(Y) > MaxCoordinate || Width > MaxCoordinate || Height > MaxCoordinate)
            {
                throw new ArgumentException("The signature rectangle must be finite, at least 20 x 10 points and within +/-100000 points.", nameof(Width));
            }

            if (!double.IsFinite(FontSize) || FontSize < 4 || FontSize > 72)
            {
                throw new ArgumentOutOfRangeException(nameof(FontSize), FontSize, "FontSize must be between 4 and 72 points.");
            }
        }
    }
}
