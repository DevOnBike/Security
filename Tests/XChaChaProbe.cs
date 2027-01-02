using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests
{
    /// <summary>Shows the key buffer that the protected member of the base class makes.</summary>
    internal sealed class XChaChaProbe() : MicrosoftXChaCha20Poly1305(new DefaultRandom())
    {
        public byte[] KeyBuffer() => CreateKeyBuffer();
    }
}
