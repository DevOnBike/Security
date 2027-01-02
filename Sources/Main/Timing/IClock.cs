namespace DevOnBike.Heimdall.Timing
{
    /// <summary>
    /// The clock that the library reads when a caller gives no time of its own: the time of a PDF signature
    /// (<see cref="PdfSigning.PdfSigningOptions.Clock"/>) and the time at which certificates must be valid
    /// (<see cref="PdfSigning.PdfValidationOptions.Clock"/>). <see cref="SystemClock"/> is the implementation for an
    /// application; a test gives a clock that stands still.
    /// <para>
    /// The clock decides which certificates are valid, so a clock that somebody else can set is a way past that check.
    /// </para>
    /// </summary>
    public interface IClock
    {
        /// <summary>The present moment. <see cref="SystemClock"/> gives it in UTC, unlike <see cref="DateTimeOffset.Now"/>.</summary>
        DateTimeOffset Now { get; }
    }
}
