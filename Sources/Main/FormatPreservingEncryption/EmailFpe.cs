using System.Net.Mail;
using System.Text;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    public class EmailFpe : AbstractFormatPreservingEncryption, IFormatPreservingEncryption
    {
        private readonly ISecret _key;

        public EmailFpe(ISecret key) : base(EmailLocalPartAlphabet.Instance)
        {
            _key = key;
        }

        public string Encrypt(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return text;
            }

            var email = new MailAddress(text);
            using var tweak = new Secret(Encoding.UTF8.GetBytes(email.Host));

            using var keyBytes = SafeByteArray.Create(_key.Length);
            using var tweakBytes = SafeByteArray.Create(tweak.Length);

            _key.Fill(keyBytes);
            tweak.Fill(tweakBytes);

            var encrypted = Encrypt(email.User, keyBytes, tweakBytes);

            return $"{encrypted}@{email.Host}";
        }

        public string Decrypt(string encrypted)
        {
            if (string.IsNullOrEmpty(encrypted))
            {
                return encrypted;
            }

            var email = new MailAddress(encrypted);

            using var tweak = new Secret(Encoding.UTF8.GetBytes(email.Host));

            using var keyBytes = SafeByteArray.Create(_key.Length);
            using var tweakBytes = SafeByteArray.Create(tweak.Length);

            _key.Fill(keyBytes);
            tweak.Fill(tweakBytes);

            var decrypted = Decrypt(email.User, keyBytes, tweakBytes);

            return $"{decrypted}@{email.Host}";
        }
    }
}
