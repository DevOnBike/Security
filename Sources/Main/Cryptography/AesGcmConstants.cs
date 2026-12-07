namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// Constants for AES-256-GCM (NIST SP 800-38D).
    /// </summary>
    public static class AesGcmConstants
    {
        public const int KeySizeInBytes = 32; // AES-256
        public const int NonceSizeInBytes = 12; // 96-bit, the GCM-recommended size
        public const int TagSizeInBytes = 16; // 128-bit
    }
}
