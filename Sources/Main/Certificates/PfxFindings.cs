using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>What was found in a PFX file so far. It owns its certificates and its key until <see cref="ToContents"/> gives them away.</summary>
    internal sealed class PfxFindings : IDisposable
    {
        private readonly List<PfxCertificate> _certificates = [];
        private PfxPrivateKey? _key;
        private bool _given;

        public void Add(PfxCertificate certificate)
        {
            _certificates.Add(certificate);

            InvalidPfxException.ThrowIfTooManyCertificates(_certificates.Count > PfxLimits.MaxCertificates);
        }

        /// <summary>Refuses a second key before the caller decrypts it.</summary>
        public void ExpectFirstKey()
        {
            InvalidPfxException.ThrowIfSecondPrivateKey(_key is not null);
        }

        public void Add(PfxPrivateKey key)
        {
            _key = key;
        }

        public PfxContents ToContents()
        {
            if (_key is null)
            {
                throw InvalidPfxException.NoPrivateKey();
            }

            var own = FindCertificate(_key) ?? throw InvalidPfxException.NoCertificateForTheKey();
            var others = new X509Certificate2Collection();

            foreach (var certificate in _certificates)
            {
                if (!ReferenceEquals(certificate, own))
                {
                    others.Add(certificate.Certificate);
                }
            }

            _given = true;

            return new PfxContents(own.Certificate, _key.Secret, others);
        }

        /// <summary>
        /// The certificate with the public key that the private key states. The identifier of the file decides between two such
        /// certificates, and alone only for a key that states no public key: the identifier is a claim of the file.
        /// </summary>
        private PfxCertificate? FindCertificate(PfxPrivateKey key)
        {
            var candidates = key.PublicKey is null
                ? []
                : _certificates.Where(c => c.PublicKey.AsSpan().SequenceEqual(key.PublicKey)).ToList();

            if (key.PublicKey is not null && candidates.Count < 2)
            {
                return candidates.FirstOrDefault();
            }

            var named = (key.PublicKey is null ? _certificates : candidates)
                .FirstOrDefault(c => key.LocalKeyId is not null && c.LocalKeyId is not null && c.LocalKeyId.AsSpan().SequenceEqual(key.LocalKeyId));

            return named ?? candidates.FirstOrDefault();
        }

        public void Dispose()
        {
            if (_given)
            {
                return;
            }

            _key?.Secret.Dispose();

            foreach (var certificate in _certificates)
            {
                certificate.Certificate.Dispose();
            }
        }
    }
}
