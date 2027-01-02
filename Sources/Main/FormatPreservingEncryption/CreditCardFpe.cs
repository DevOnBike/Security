using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    public class CreditCardFpe : AbstractFormatPreservingEncryption, IFormatPreservingEncryption
    {
        private readonly ISecret _key;
        private readonly ISecret _tweak;

        public CreditCardFpe(ISecret key, ISecret tweak) : base(DigitsAlphabet.Instance)
        {
            _key = key;
            _tweak = tweak;
        }

        public string Encrypt(string text)
        {
            using var keyBytes = SafeByteArray.Create(_key.Length);
            using var tweakBytes = SafeByteArray.Create(_tweak.Length);

            _key.Fill(keyBytes);
            _tweak.Fill(tweakBytes);

            return Encrypt(text, keyBytes, tweakBytes);
        }

        public string Decrypt(string encrypted)
        {
            using var keyBytes = SafeByteArray.Create(_key.Length);
            using var tweakBytes = SafeByteArray.Create(_tweak.Length);

            _key.Fill(keyBytes);
            _tweak.Fill(tweakBytes);

            return Decrypt(encrypted, keyBytes, tweakBytes);
        }
    }
}
