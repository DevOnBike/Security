using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The document is a PDF, and it uses a feature that this library does not process: encryption, a certification that allows
    /// no changes, a stream filter, a length above 2 GB.
    /// <para>It is a <see cref="NotSupportedException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class UnsupportedPdfException : NotSupportedException
    {
        private UnsupportedPdfException(string message, Exception? cause = null) : base(message, cause)
        {
        }

        internal static void ThrowIfEncrypted([DoesNotReturnIf(true)] bool encrypted)
        {
            if (encrypted)
            {
                throw new UnsupportedPdfException("Encrypted documents are not supported. Sign the document before encrypting it, or sign an unencrypted copy.");
            }
        }

        internal static void ThrowIfCertified([DoesNotReturnIf(true)] bool noChanges)
        {
            if (noChanges)
            {
                throw new UnsupportedPdfException("The document is certified (DocMDP level 1) and allows no changes, so it cannot be signed again.");
            }
        }

        internal static void ThrowIfTooLong([DoesNotReturnIf(true)] bool tooLong)
        {
            if (tooLong)
            {
                throw new UnsupportedPdfException("PDF documents larger than 2 GB are not supported.");
            }
        }

        internal static void ThrowIfOtherFilter([DoesNotReturnIf(true)] bool other, IReadOnlyList<string> filters)
        {
            if (other)
            {
                throw new UnsupportedPdfException($"A structural stream uses the filter chain '{LibraryText.OneLine(string.Join(' ', filters))}'; only /FlateDecode is supported.");
            }
        }

        internal static void ThrowIfTiffPredictor([DoesNotReturnIf(true)] bool isTiff, int predictor)
        {
            if (isTiff)
            {
                throw new UnsupportedPdfException($"The TIFF predictor ({predictor}) is not supported in structural streams.");
            }
        }

        internal static UnsupportedPdfException SigFlagsWithoutNumber()
        {
            return new("The /SigFlags of the existing /AcroForm is not a plain integer.");
        }
    }
}
