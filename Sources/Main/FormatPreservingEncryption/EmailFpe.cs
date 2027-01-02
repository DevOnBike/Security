using System.Text;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.FormatPreservingEncryption
{
    /// <summary>
    /// Format-preserving encryption (NIST SP 800-38G FF1) of the local part of an e-mail address; the host is kept
    /// and, as public data, used as the tweak, so the same local part gives different ciphertexts at different hosts.
    /// <para>
    /// The alphabet is <c>a-z A-Z 0-9 . - _</c>, so the local part must consist of these characters only and be at least
    /// 4 characters long (FF1 domain floor). Quoted local parts, display names (<c>Name &lt;a@b.c&gt;</c>), comments and
    /// <c>+</c> tags are not supported and are rejected with <see cref="ArgumentException"/> instead of being altered.
    /// The address is split at the <b>last</b> <c>@</c>, so every string the cipher can produce (it may start with a dot or
    /// contain <c>..</c>, which RFC 5322 parsers refuse) can be decrypted again.
    /// </para>
    /// <para>
    /// FF1 is <b>not authenticated</b>: <see cref="Decrypt"/> returns some string for any input of the right alphabet, also
    /// for a value that was never produced by <see cref="Encrypt"/> or was altered. Use it to hide data in an existing
    /// schema, not to prove where a value came from.
    /// </para>
    /// <para>
    /// The host is part of the tweak byte for byte, so <c>a@Example.com</c> and <c>a@example.com</c> encrypt differently. That keeps
    /// existing ciphertexts decryptable; pass <c>normalizeHostCase: true</c> for new data when the case of the host may change
    /// on its way (mail systems lower-case it), at the price that the ciphertexts then differ from those of the default mode
    /// for hosts containing upper-case letters. The host itself is returned exactly as it was given.
    /// </para>
    /// </summary>
    public class EmailFpe : AbstractFormatPreservingEncryption, IFormatPreservingEncryption
    {
        /// <summary>
        /// Generous bounds (RFC 5321 says 64 and 255): they only keep the work per call bounded, they do not validate addresses.
        /// The local part is what FF1 processes, and that work grows faster than the square of the length, so its bound is
        /// <see cref="AbstractFormatPreservingEncryption.MaxLength"/> of the base class (256 since 11.3.0; it was 1024,
        /// which cost a third of a second per call). The host is only the tweak, whose cost is linear.
        /// </summary>
        private const int MaxHostLength = 1024;

        private readonly ISecret _key;
        private readonly bool _normalizeHostCase;

        public EmailFpe(ISecret key) : this(key, normalizeHostCase: false)
        {
        }

        public EmailFpe(ISecret key, bool normalizeHostCase) : base(EmailLocalPartAlphabet.Instance)
        {
            ArgumentNullException.ThrowIfNull(key);

            _key = key;
            _normalizeHostCase = normalizeHostCase;
        }

        public string Encrypt(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return text;
            }

            return Process(text, encrypt: true);
        }

        public string Decrypt(string encrypted)
        {
            if (string.IsNullOrEmpty(encrypted))
            {
                return encrypted;
            }

            return Process(encrypted, encrypt: false);
        }

        private string Process(string address, bool encrypt)
        {
            var (local, host) = Split(address.Trim(), MaxLength); // the old parser trimmed too: values from CSV files and databases often carry blanks
            var tweak = Encoding.UTF8.GetBytes(_normalizeHostCase ? host.ToLowerInvariant() : host);

            using var keyBytes = SafeByteArray.Create(_key.Length);

            _key.Fill(keyBytes);

            var result = encrypt ? Encrypt(local, keyBytes, tweak) : Decrypt(local, keyBytes, tweak);

            return $"{result}@{host}";
        }

        private static (string Local, string Host) Split(string address, int maxLocalPartLength)
        {
            // never echo the address in a message: it is personal data
            var at = address.LastIndexOf('@');

            if (at <= 0 || at == address.Length - 1)
            {
                throw new ArgumentException("The value is not an e-mail address of the form local@host.", nameof(address));
            }

            var local = address[..at];
            var host = address[(at + 1)..];

            if (local.Length > maxLocalPartLength || host.Length > MaxHostLength)
            {
                throw new ArgumentException(
                    FormattableString.Invariant(
                        $"The e-mail address is longer than this class processes ({maxLocalPartLength} characters before the '@', {MaxHostLength} after it)."),
                    nameof(address));
            }

            foreach (var character in local)
            {
                if (!EmailLocalPartAlphabet.Characters.Contains(character))
                {
                    throw new ArgumentException(
                        "The local part may contain only the letters a-z and A-Z, digits, '.', '-' and '_' " +
                        "(quoted strings, display names and '+' tags are not supported).",
                        nameof(address));
                }
            }

            foreach (var character in host)
            {
                if (char.IsWhiteSpace(character) || char.IsControl(character) || character is '@' or '<' or '>')
                {
                    throw new ArgumentException("The host part contains characters that are not allowed.", nameof(address));
                }
            }

            return (local, host);
        }
    }
}
