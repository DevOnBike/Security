using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The signature is longer than the space that the document reserves for it. Give
    /// <see cref="PdfSigningOptions.SignatureSize"/> a larger value and sign again: a certificate chain and a time stamp make a
    /// signature longer.
    /// <para>It is an <see cref="InvalidOperationException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class PdfSignatureSizeException : InvalidOperationException
    {
        private PdfSignatureSizeException(string message) : base(message)
        {
        }

        internal static void ThrowIfLonger(int length, int reserved)
        {
            if (length > reserved)
            {
                throw new PdfSignatureSizeException($"The signature ({length} bytes) does not fit the reserved {reserved} bytes. Increase PdfSigningOptions.SignatureSize.");
            }
        }
    }
}
