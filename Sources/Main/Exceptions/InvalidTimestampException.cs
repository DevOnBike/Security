using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The answer of the time-stamping authority is not a valid time stamp. <c>BouncyCastleTimestampClient</c> raises it for each
    /// refused answer. <c>MicrosoftTimestampClient</c> raises it for an answer that is too large and for a key of the authority that
    /// is out of bounds; for all others it lets the <see cref="CryptographicException"/> of the platform through. Catch that
    /// base type to get both.
    /// <para>It is a <see cref="CryptographicException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class InvalidTimestampException : CryptographicException
    {
        private InvalidTimestampException(string message, Exception? cause = null) : base(message, cause)
        {
        }

        internal static void ThrowIfTooLarge([DoesNotReturnIf(true)] bool tooLarge)
        {
            if (tooLarge)
            {
                throw new InvalidTimestampException("The time-stamping authority sent an implausibly large response.");
            }
        }

        internal static InvalidTimestampException NoToken()
        {
            return new("The time-stamping authority sent no token: it refused the request, or its answer is not complete.");
        }

        internal static InvalidTimestampException NoCertificate()
        {
            return new("The time-stamping authority sent a token without its certificate.");
        }

        internal static void ThrowIfNotSignedData([DoesNotReturnIf(true)] bool other)
        {
            if (other)
            {
                throw new InvalidTimestampException("The time-stamping authority sent a token that is not CMS SignedData.");
            }
        }

        internal static void ThrowIfNoTimestampInfo([DoesNotReturnIf(true)] bool other)
        {
            if (other)
            {
                throw new InvalidTimestampException("The time-stamping authority sent a token whose content is not a TSTInfo.");
            }
        }

        internal static InvalidTimestampException NotReadable(Exception cause)
        {
            return new($"Invalid answer from the time-stamping authority: {LibraryText.Of(cause)}", cause);
        }

        /// <param name="unfit">What is wrong with the key (what <c>PublicKeyBounds.Error</c> gives), or <c>null</c>.</param>
        internal static void ThrowIfKeyIsUnfit(string? unfit)
        {
            if (unfit is not null)
            {
                throw new InvalidTimestampException($"Invalid answer from the time-stamping authority: {unfit}");
            }
        }
    }
}
