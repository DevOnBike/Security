namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>What a key of the PKCS #12 derivation is for; the value is the byte <c>ID</c> of RFC 7292, appendix B.3.</summary>
    internal enum PfxKeyPurpose : byte
    {
        Encryption = 1,
        InitializationVector = 2,
        Mac = 3
    }
}
