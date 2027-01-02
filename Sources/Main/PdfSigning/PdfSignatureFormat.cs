namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>The <c>/SubFilter</c> a signature is written with.</summary>
    public enum PdfSignatureFormat
    {
        /// <summary><c>adbe.pkcs7.detached</c>.</summary>
        Pkcs7Detached = 0,

        /// <summary><c>ETSI.CAdES.detached</c> (PAdES).</summary>
        CadesDetached = 1
    }
}
