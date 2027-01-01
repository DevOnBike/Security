using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.Randomization
{
    public class BouncyCastleRandom : IRandom
    {
        private readonly SecureRandom _generator = RecommendedSecureRandom.Instance;
                
        public int Next()
        {
            return _generator.Next();
        }

        public void Fill(byte[] toFill)
        {
            _generator.NextBytes(toFill);
        }
        
        public void Fill(Span<byte> toFill)
        {
            _generator.NextBytes(toFill);
        }

        public byte[] GenerateSeed(int numBytes)
        {
            if (numBytes < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(numBytes), "Seed length should be > 0");
            }

#pragma warning disable HMD006 // random bytes for any purpose, as the interface states; the library takes no key from this method
            return _generator.GenerateSeed(numBytes);
#pragma warning restore HMD006
        }
    }
}

