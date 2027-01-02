using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The document is not a PDF that this library can read: its structure is damaged, or it exceeds a limit that protects the
    /// reader. Signing and validation raise it for a document from outside, whatever its bytes are.
    /// <para>It is a <see cref="FormatException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class MalformedPdfException : FormatException
    {
        private MalformedPdfException(string message, Exception? cause = null) : base(message, cause)
        {
        }

        internal static void ThrowIfNoHeader([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new MalformedPdfException("The input is not a PDF document (missing %PDF- header).");
            }
        }

        internal static void ThrowIfLarger([DoesNotReturnIf(true)] bool larger, long maxLength)
        {
            if (larger)
            {
                throw new MalformedPdfException($"The PDF is larger than {nameof(PdfValidationOptions)}.{nameof(PdfValidationOptions.MaxDocumentLength)} ({maxLength} bytes).");
            }
        }

        internal static MalformedPdfException NotReadable(Exception cause)
        {
            return new("Malformed PDF: the document structure could not be read.", cause);
        }

        internal static MalformedPdfException OffsetOutsideTheFile()
        {
            return new("Malformed PDF: an offset points outside the file.");
        }

        internal static void ThrowIfNotFound([DoesNotReturnIf(true)] bool missing, string literal, int offset)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: expected '{literal}' at offset {offset}.");
            }
        }

        internal static void ThrowIfEndOfFile([DoesNotReturnIf(true)] bool atEnd)
        {
            if (atEnd)
            {
                throw new MalformedPdfException("Malformed PDF: unexpected end of file.");
            }
        }

        internal static void ThrowIfHexStringDoesNotEnd([DoesNotReturnIf(true)] bool atEnd)
        {
            if (atEnd)
            {
                throw new MalformedPdfException("Malformed PDF: unterminated hexadecimal string.");
            }
        }

        internal static MalformedPdfException StringDoesNotEnd()
        {
            return new("Malformed PDF: unterminated string.");
        }

        internal static void ThrowIfArrayDoesNotEnd([DoesNotReturnIf(true)] bool atEnd)
        {
            if (atEnd)
            {
                throw new MalformedPdfException("Malformed PDF: unterminated array.");
            }
        }

        internal static void ThrowIfUnexpectedByte([DoesNotReturnIf(true)] bool unexpected, int offset)
        {
            if (unexpected)
            {
                throw new MalformedPdfException($"Malformed PDF: unexpected byte at offset {offset}.");
            }
        }

        internal static MalformedPdfException NestedTooDeep()
        {
            return new($"Malformed PDF: arrays and dictionaries are nested more than {PdfLimits.MaxNesting} levels deep.");
        }

        internal static void ThrowIfNoDictionaryKey([DoesNotReturnIf(true)] bool missing, int offset)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: dictionary key expected at offset {offset}.");
            }
        }

        internal static void ThrowIfStreamIsTooLarge([DoesNotReturnIf(true)] bool tooLarge)
        {
            if (tooLarge)
            {
                throw new MalformedPdfException("Malformed PDF: a structural stream is implausibly large once decompressed.");
            }
        }

        internal static MalformedPdfException StreamDoesNotInflate(Exception cause)
        {
            return new("Malformed PDF: a structural stream does not inflate.", cause);
        }

        internal static void ThrowIfPredictorIsOutOfRange([DoesNotReturnIf(true)] bool outOfRange)
        {
            if (outOfRange)
            {
                throw new MalformedPdfException("Malformed PDF: the predictor parameters are out of range.");
            }
        }

        internal static void ThrowIfRowsDoNotFit([DoesNotReturnIf(true)] bool doNotFit)
        {
            if (doNotFit)
            {
                throw new MalformedPdfException("Malformed PDF: the predictor row layout does not match the stream length.");
            }
        }

        internal static MalformedPdfException UnknownPredictorFilter(byte filter)
        {
            return new($"Malformed PDF: unknown PNG predictor filter {filter}.");
        }

        internal static void ThrowIfNoStream([DoesNotReturnIf(true)] bool missing, int number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} is expected to be a stream.");
            }
        }

        internal static void ThrowIfStreamDoesNotEnd([DoesNotReturnIf(true)] bool missing, int? number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: stream of object {number} has no endstream.");
            }
        }

        internal static void ThrowIfRawStreamIsTooLarge([DoesNotReturnIf(true)] bool tooLarge, int? number)
        {
            if (tooLarge)
            {
                throw new MalformedPdfException($"Malformed PDF: the structural stream of object {number} is larger than {PdfLimits.MaxRawStream} bytes.");
            }
        }

        internal static void ThrowIfStreamsAreTooLarge([DoesNotReturnIf(true)] bool tooLarge)
        {
            if (tooLarge)
            {
                throw new MalformedPdfException($"Malformed PDF: its structural streams decode to more than {PdfLimits.MaxDecodedTotal} bytes in total.");
            }
        }

        internal static void ThrowIfTooManyEntries([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new MalformedPdfException($"Malformed PDF: its dictionaries have more than {PdfLimits.MaxDictionaryEntries} entries in total.");
            }
        }

        internal static void ThrowIfReadManyTimes([DoesNotReturnIf(true)] bool spent)
        {
            if (spent)
            {
                throw new MalformedPdfException("Malformed PDF: its objects make the reader read the same bytes many times.");
            }
        }

        internal static void ThrowIfNoDictionary([DoesNotReturnIf(true)] bool missing, int number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} is not a dictionary.");
            }
        }

        internal static void ThrowIfNoArray([DoesNotReturnIf(true)] bool missing, int number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} was expected to be an array.");
            }
        }

        internal static void ThrowIfTooManyDictionaries([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new MalformedPdfException("Malformed PDF: an array lists implausibly many dictionaries.");
            }
        }

        internal static void ThrowIfNotInUse([DoesNotReturnIf(true)] bool missing, int number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} is not in use (missing or free cross-reference entry).");
            }
        }

        internal static void ThrowIfUnknownEntryType([DoesNotReturnIf(true)] bool unknown, int number, int type)
        {
            if (unknown)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} has an unknown cross-reference entry type {type}.");
            }
        }

        internal static void ThrowIfOutsideTheFile([DoesNotReturnIf(true)] bool outside, int number)
        {
            if (outside)
            {
                throw new MalformedPdfException($"Malformed PDF: the offset of object {number} lies outside the file.");
            }
        }

        internal static MalformedPdfException NoObjectHeader(int offset)
        {
            return new($"Malformed PDF: object header expected at offset {offset}.");
        }

        internal static void ThrowIfOtherObject([DoesNotReturnIf(true)] bool other, int? expected, int found)
        {
            if (other)
            {
                throw new MalformedPdfException($"Malformed PDF: xref points object {expected} at object {found}.");
            }
        }

        internal static MalformedPdfException NoReference(string key)
        {
            return new($"Malformed PDF: an indirect reference was expected for {key}.");
        }

        internal static void ThrowIfInvalidObjectStream([DoesNotReturnIf(true)] bool invalid, int number)
        {
            if (invalid)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} names an invalid object stream.");
            }
        }

        internal static void ThrowIfNotInObjectStream([DoesNotReturnIf(true)] bool missing, int number, int stream)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} is not in object stream {stream}.");
            }
        }

        internal static void ThrowIfObjectStreamIsNotInUse([DoesNotReturnIf(true)] bool missing, int stream)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object stream {stream} is not an ordinary in-use object.");
            }
        }

        internal static void ThrowIfObjectStreamIsOutsideTheFile([DoesNotReturnIf(true)] bool outside, int stream)
        {
            if (outside)
            {
                throw new MalformedPdfException($"Malformed PDF: the offset of object stream {stream} lies outside the file.");
            }
        }

        internal static void ThrowIfNoObjectStream([DoesNotReturnIf(true)] bool missing, int number)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: object {number} is not an object stream.");
            }
        }

        internal static MalformedPdfException ObjectStreamWithoutCount(int stream)
        {
            return new($"Malformed PDF: object stream {stream} lacks /N or /First.");
        }

        internal static void ThrowIfObjectStreamHoldsLess([DoesNotReturnIf(true)] bool holdsLess, int stream)
        {
            if (holdsLess)
            {
                throw new MalformedPdfException($"Malformed PDF: object stream {stream} declares more objects than it can hold.");
            }
        }

        internal static void ThrowIfTextIsTooLong([DoesNotReturnIf(true)] bool tooLong, string key)
        {
            if (tooLong)
            {
                throw new MalformedPdfException($"Malformed PDF: the {key} of a signature is longer than {PdfLimits.MaxSignatureText} bytes.");
            }
        }

        internal static MalformedPdfException DamagedObjectStreamHeader(int stream)
        {
            return new($"Malformed PDF: object stream {stream} has a damaged header.");
        }

        internal static void ThrowIfNoPage([DoesNotReturnIf(true)] bool none)
        {
            if (none)
            {
                throw new MalformedPdfException("Malformed PDF: the page tree has no pages.");
            }
        }

        internal static void ThrowIfPageTreeIsTooLarge([DoesNotReturnIf(true)] bool tooLarge)
        {
            if (tooLarge)
            {
                throw new MalformedPdfException("Malformed PDF: the page tree is too large or too deep.");
            }
        }

        internal static void ThrowIfCatalogHasNoPages([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new MalformedPdfException("Malformed PDF: the catalog has no /Pages.");
            }
        }

        internal static void ThrowIfNoAcroForm([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new MalformedPdfException("Malformed PDF: /AcroForm is neither a dictionary nor a reference.");
            }
        }

        internal static void ThrowIfTooManyFields([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new MalformedPdfException($"Malformed PDF: its form has more than {PdfLimits.MaxFormFields} fields.");
            }
        }

        internal static void ThrowIfTooManySignatures([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new MalformedPdfException($"Malformed PDF: more than {PdfLimits.MaxSignatures} signatures.");
            }
        }

        internal static void ThrowIfSignaturesCostTooMuch([DoesNotReturnIf(true)] bool tooMuch)
        {
            if (tooMuch)
            {
                throw new MalformedPdfException("Malformed PDF: its signatures make the reader digest the same bytes many times.");
            }
        }

        internal static void ThrowIfKeysCostTooMuch([DoesNotReturnIf(true)] bool tooMuch)
        {
            if (tooMuch)
            {
                throw new MalformedPdfException("Malformed PDF: the RSA keys of its signatures are too many and too large to be checked.");
            }
        }

        internal static void ThrowIfNoStartXref([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new MalformedPdfException("Malformed PDF: 'startxref' not found near the end of the file.");
            }
        }

        internal static MalformedPdfException InvalidStartXref()
        {
            return new("Malformed PDF: invalid startxref offset.");
        }

        internal static void ThrowIfXrefIsCyclic([DoesNotReturnIf(true)] bool cyclic)
        {
            if (cyclic)
            {
                throw new MalformedPdfException("Malformed PDF: cyclic xref chain.");
            }
        }

        internal static void ThrowIfInvalidXrefStm([DoesNotReturnIf(true)] bool invalid)
        {
            if (invalid)
            {
                throw new MalformedPdfException("Malformed PDF: invalid /XRefStm offset.");
            }
        }

        internal static MalformedPdfException InvalidPrev()
        {
            return new("Malformed PDF: invalid /Prev offset.");
        }

        internal static MalformedPdfException NoXrefSubsection(int offset)
        {
            return new($"Malformed PDF: xref subsection header expected at offset {offset}.");
        }

        internal static void ThrowIfXrefSubsectionIsOutOfRange([DoesNotReturnIf(true)] bool outOfRange)
        {
            if (outOfRange)
            {
                throw new MalformedPdfException("Malformed PDF: an xref subsection names object numbers that are out of range.");
            }
        }

        internal static MalformedPdfException InvalidXrefEntry()
        {
            return new("Malformed PDF: invalid xref entry.");
        }

        internal static void ThrowIfTooManyXrefEntries([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new MalformedPdfException($"Malformed PDF: more than {PdfLimits.MaxXrefEntries} cross-reference entries.");
            }
        }

        internal static void ThrowIfNoXrefStream([DoesNotReturnIf(true)] bool missing, int offset)
        {
            if (missing)
            {
                throw new MalformedPdfException($"Malformed PDF: expected a cross-reference stream at offset {offset}.");
            }
        }

        internal static void ThrowIfInvalidWidths([DoesNotReturnIf(true)] bool invalid)
        {
            if (invalid)
            {
                throw new MalformedPdfException("Malformed PDF: invalid /W in a cross-reference stream.");
            }
        }

        internal static MalformedPdfException XrefStreamWithoutSize()
        {
            return new("Malformed PDF: a cross-reference stream has no valid /Size.");
        }

        internal static void ThrowIfInvalidIndex([DoesNotReturnIf(true)] bool invalid)
        {
            if (invalid)
            {
                throw new MalformedPdfException("Malformed PDF: invalid /Index in a cross-reference stream.");
            }
        }

        internal static void ThrowIfIndexIsOutOfRange([DoesNotReturnIf(true)] bool outOfRange)
        {
            if (outOfRange)
            {
                throw new MalformedPdfException("Malformed PDF: /Index of a cross-reference stream is out of range.");
            }
        }

        internal static void ThrowIfXrefStreamIsShort([DoesNotReturnIf(true)] bool isShort)
        {
            if (isShort)
            {
                throw new MalformedPdfException("Malformed PDF: a cross-reference stream is shorter than its /Index declares.");
            }
        }

        internal static MalformedPdfException TrailerWithoutSize()
        {
            return new("Malformed PDF: the trailer has no valid /Size.");
        }

        internal static void ThrowIfObjectNumbersAreTooLarge([DoesNotReturnIf(true)] bool tooLarge)
        {
            if (tooLarge)
            {
                throw new MalformedPdfException("Malformed PDF: object numbers are too large.");
            }
        }
    }
}
