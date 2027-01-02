using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The time-stamping authority did not answer completely within <see cref="AbstractTimestampClient.RequestTimeout"/>. The
    /// inner exception is a <see cref="TimeoutException"/>, as for the timeout of an <see cref="HttpClient"/>. A cancellation by
    /// the caller is not this type.
    /// <para>It is a <see cref="TaskCanceledException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class TimestampTimeoutException : TaskCanceledException
    {
        private TimestampTimeoutException(string message, Exception? cause) : base(message, new TimeoutException(message, cause))
        {
        }

        internal static TimestampTimeoutException After(TimeSpan timeout, Exception? cause)
        {
            return new(FormattableString.Invariant(
                $"The time-stamping authority did not answer completely within {timeout.TotalSeconds} seconds."), cause);
        }
    }
}
