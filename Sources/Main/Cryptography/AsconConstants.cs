namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Constants for Ascon-AEAD128 (NIST SP 800-232).
    /// </summary>
    public static class AsconConstants
    {
        public const int KeySizeInBytes = 16; // 128-bit
        public const int NonceSizeInBytes = 16; // 128-bit
        public const int TagSizeInBytes = 16; // 128-bit
    }
}
