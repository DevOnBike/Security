using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>The read of a <see cref="SealedSecret"/> as a user of the package writes it, for the assertions.</summary>
    internal static class SealedSecretReads
    {
        /// <summary>The secret opens and has exactly these bytes.</summary>
        public static bool Holds(this SealedSecret secret, ReadOnlySpan<byte> expected)
        {
            using var open = secret.Open();

            return open.Span.SequenceEqual(expected);
        }
    }
}
