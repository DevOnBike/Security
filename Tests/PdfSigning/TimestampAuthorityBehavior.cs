namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>What <see cref="FakeTimestampAuthority"/> answers.</summary>
    public enum TimestampAuthorityBehavior
    {
        Grant,
        Reject,
        ServerError,
        Garbage,
        WrongNonce,

        /// <summary>A granted answer for this request in which one byte of the token's signature value is changed.</summary>
        BadTokenSignature,

        /// <summary>Answers with headers, then a body that never ends (see <see cref="StallingStream"/>).</summary>
        StallingBody,

        /// <summary>Does not answer at all until the request is cancelled.</summary>
        NoAnswer
    }
}
