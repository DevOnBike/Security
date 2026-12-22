using Org.BouncyCastle.Crypto.Utilities;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    public class EmailLocalPartAlphabet : BasicAlphabetMapper
    {
        internal const string Characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_";

        public static readonly EmailLocalPartAlphabet Instance = new();

        private EmailLocalPartAlphabet() : this(Characters)
        {
        }

        protected EmailLocalPartAlphabet(string alphabet) : base(alphabet)
        {
        }
    }
}
