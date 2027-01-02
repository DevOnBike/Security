using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Fpe;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    /// <summary>
    /// FF1 format-preserving encryption (NIST SP 800-38G) of text over an alphabet, with the Bouncy Castle engine and AES.
    /// The result has the length of the input and consists of characters of the same alphabet.
    /// <para>
    /// FF1 is deterministic: the same key, tweak and text always give the same result. It is not authenticated:
    /// decryption does not detect a value that was altered or was never encrypted. The tweak is public data that
    /// separates contexts (the same text encrypts differently under another tweak); it is not a nonce and may repeat.
    /// </para>
    /// <para>
    /// Text whose domain (radix^length) holds fewer than 1 000 000 values is rejected with <see cref="ArgumentException"/>;
    /// see <see cref="ValidateDomainSize"/>. The key is an AES key (16, 24 or 32 bytes).
    /// </para>
    /// <para>
    /// Text longer than <see cref="MaxLength"/> characters (256 unless a subclass says otherwise) is rejected with
    /// <see cref="ArgumentException"/> since 11.3.0. The work of FF1 grows faster than the square of the length
    /// (256 digits take about 10 milliseconds, 4000 digits took several seconds), so text of unbounded length from
    /// outside is a way to keep a processor busy.
    /// </para>
    /// </summary>
    public abstract class AbstractFormatPreservingEncryption
    {
        /// <summary>The value of <see cref="MaxLength"/> unless a subclass overrides it.</summary>
        public const int DefaultMaxLength = 256;

        /// <summary>The alphabet of the text; the number of its characters is the FF1 radix.</summary>
        protected readonly IAlphabetMapper Alphabet;

        protected AbstractFormatPreservingEncryption(IAlphabetMapper alphabet)
        {
            Alphabet = alphabet;
        }

        /// <summary>
        /// Longest text, in characters, one call processes. It bounds the work per call; raise it in a subclass only for
        /// text whose length the caller controls.
        /// </summary>
        protected virtual int MaxLength => DefaultMaxLength;

        /// <summary>Encrypts <paramref name="text"/> with FF1 under an AES key and a public tweak.</summary>
        protected virtual string Encrypt(string text, ReadOnlySpan<byte> key, byte[] tweak)
        {
            return Execute(text, key, tweak, true);
        }

        /// <summary>Reverses <see cref="Encrypt"/>; needs the same key and the same tweak.</summary>
        protected virtual string Decrypt(string encrypted, ReadOnlySpan<byte> key, byte[] tweak)
        {
            return Execute(encrypted, key, tweak, false);
        }

        /// <summary>
        /// Checks the domain size, maps the characters to their indexes in <see cref="Alphabet"/>, runs the FF1 engine and
        /// maps the result back. A character outside the alphabet is refused by the mapper: Bouncy Castle's
        /// <c>BasicAlphabetMapper</c> raises <see cref="InvalidOperationException"/>.
        /// </summary>
        protected virtual string Execute(string text, ReadOnlySpan<byte> key, byte[] tweak, bool forEncryption)
        {
            ValidateDomainSize(text);

            if (text.Length > MaxLength)
            {
                // never echo the text: it is the secret, or personal data
                throw new ArgumentException(
                    FormattableString.Invariant($"Input too long: this class processes at most {MaxLength} characters per call."),
                    nameof(text));
            }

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

        /// <summary>Builds the engine parameters: the key, the radix of <see cref="Alphabet"/> and the tweak.</summary>
        protected virtual FpeParameters CreateParameters(ReadOnlySpan<byte> key, byte[] tweak)
        {
            return new FpeParameters(new KeyParameter(key), Alphabet.Radix, tweak);
        }

        /// <summary>Returns an engine from <see cref="CreateEngine()"/>, initialised for one direction.</summary>
        protected virtual FpeEngine CreateEngine(FpeParameters parameters, bool forEncryption)
        {
            var engine = CreateEngine();

            engine.Init(forEncryption, parameters);

            return engine;
        }

        /// <summary>Returns a new FF1 engine. Another engine here is another algorithm: its output is not FF1.</summary>
        protected virtual FpeEngine CreateEngine()
        {
            return new FpeFf1Engine();
        }
    }
}
