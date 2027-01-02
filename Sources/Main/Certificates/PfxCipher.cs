namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>The block ciphers that encrypt a PFX file, each in CBC mode.</summary>
    internal enum PfxCipher
    {
        Aes,
        TripleDes,
        Rc2
    }
}
