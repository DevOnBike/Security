using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Fpe;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    public abstract class AbstractFormatPreservingEncryption
    {
        protected readonly IAlphabetMapper Alphabet;

        protected AbstractFormatPreservingEncryption(IAlphabetMapper alphabet)
        {
            Alphabet = alphabet;
        }

        protected virtual string Encrypt(string text, ReadOnlySpan<byte> key, byte[] tweak)
        {
            return Execute(text, key, tweak, true);
        }

        protected virtual string Decrypt(string encrypted, ReadOnlySpan<byte> key, byte[] tweak)
        {
            return Execute(encrypted, key, tweak, false);
        }

        protected virtual string Execute(string text, ReadOnlySpan<byte> key, byte[] tweak, bool forEncryption)
        {
            ValidateDomainSize(text);

            var bytes = Alphabet.ConvertToIndexes(text.ToCharArray());
            var parameters = CreateParameters(key, tweak);
            var engine = CreateEngine(parameters, forEncryption);

            engine.ProcessBlock(bytes, 0, bytes.Length, bytes, 0);

            var output = Alphabet.ConvertToChars(bytes);

            return new string(output);
        }

        /// <summary>
        /// NIST SP 800-38G requires the FF1 message domain to hold at least
        /// one million values (radix^length >= 1 000 000); shorter inputs are
        /// vulnerable to exhaustive-search and distinguishing attacks.
        /// For the digits alphabet (radix 10) this means a minimum of 6 characters.
        /// </summary>
        protected virtual void ValidateDomainSize(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                throw new ArgumentException("Input must not be null or empty.", nameof(text));
            }

            var minLength = 0;
            var domain = 1d;

            while (domain < 1_000_000d)
            {
                domain *= Alphabet.Radix;
                minLength++;
            }

            if (text.Length < minLength)
            {
                throw new ArgumentException(
                    $"Input too short for FF1: radix {Alphabet.Radix} requires at least {minLength} characters " +
                    "so the domain holds >= 1,000,000 values (NIST SP 800-38G).",
                    nameof(text));
            }
        }

        protected virtual FpeParameters CreateParameters(ReadOnlySpan<byte> key, byte[] tweak)
        {
            return new FpeParameters(new KeyParameter(key), Alphabet.Radix, tweak);
        }

        protected virtual FpeEngine CreateEngine(FpeParameters parameters, bool forEncryption)
        {
            var engine = CreateEngine();

            engine.Init(forEncryption, parameters);

            return engine;
        }

        protected virtual FpeEngine CreateEngine()
        {
            return new FpeFf1Engine();
        }
    }
}
