using DevOnBike.Heimdall.Certificates;
using DevOnBike.Heimdall.Certificates.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Certificates
{
    internal sealed record PfxFixture(string Name, string Password, string KeyHash, string CertificateHash, string Base64)
    {
        public byte[] Bytes => Convert.FromBase64String(Base64);

        public ISecret Secret => new Secret(System.Text.Encoding.UTF8.GetBytes(Password));

        public static IPfxReader Reader(string name) => name == "microsoft" ? new MicrosoftPfxReader() : new BouncyCastlePfxReader();
    }
}
