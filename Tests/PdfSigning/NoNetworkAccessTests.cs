using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// A document must not make the validating machine contact an address of the document's choosing. The signer
    /// certificate of these tests names a loopback listener as the place to fetch its issuer (AIA), its revocation list
    /// (CDP) and its OCSP answer; the issuer itself is in neither the document nor the trusted set, so a chain engine
    /// that is allowed to download has every reason to call. The listener counts the connections.
    /// </summary>
    public sealed class NoNetworkAccessTests
    {
        /// <summary>
        /// The two control tests failed on macOS (manual run of the `mac` job on 2027-01-01, both target frameworks):
        /// the chain engine of macOS did not call the listener in 10 seconds when it was allowed to. The cause is not
        /// known. Without a control that works, "no connection" is no result there, so all four tests are skipped on
        /// macOS and the rule has no evidence on that system.
        /// </summary>
        private const string NoEvidenceOnMacOs =
            "On macOS the chain engine does not call the loopback listener of this test when downloads are allowed, " +
            "so the test cannot tell 'no request' from 'no request seen'. The rule has no evidence on macOS.";

        [NotOnMacOsFact(NoEvidenceOnMacOs)]
        public void Validate_Should_SendNoRequest_WithDefaultOptions_ForACertificateThatNamesDownloadAddresses()
        {
            using var probe = new ConnectionProbe();

            var (signed, _) = SignWithCertificatePointingAt(probe);

            IPdfSignatureValidator[] validators = [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

            foreach (var validator in validators)
            {
                var fromArray = Assert.Single(validator.Validate(signed));

                Assert.True(fromArray.IntegrityValid);
                Assert.False(fromArray.CertificateChainValid);
                Assert.False(fromArray.IsValid);

                using var stream = new MemoryStream(signed);

                Assert.False(Assert.Single(validator.Validate(stream)).IsValid);

                // trust anchors given, the issuer still missing: the same question to the chain engine, by another path
                var withAnchor = Assert.Single(validator.Validate(signed, new PdfValidationOptions { TrustedCertificates = [TestCertificates.Rsa] }));

                Assert.False(withAnchor.IsValid);
            }

            // a download would have come while Validate ran; give a late one a moment before the count is read
            Thread.Sleep(300);

            Assert.Equal(0, probe.Connections);
        }

        /// <summary>
        /// The control of the test above: with downloads allowed the same document does make the machine call the
        /// listener, so the listener is able to see a request and "no connection" above is a result, not a blind spot.
        /// </summary>
        [NotOnMacOsFact(NoEvidenceOnMacOs)]
        public void Validate_Should_ContactTheAddressInTheCertificate_OnlyWhenDownloadsAreAllowed()
        {
            using var probe = new ConnectionProbe();

            var (signed, _) = SignWithCertificatePointingAt(probe);
            var options = new PdfValidationOptions { AllowCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(5) };

            var result = Assert.Single(new MicrosoftPdfSignatureValidator().Validate(signed, options));

            // the listener answers 404, so the chain is still incomplete
            Assert.False(result.IsValid);
            Assert.True(probe.WaitForConnection(TimeSpan.FromSeconds(10)), "The chain engine did not call the address in the certificate.");
        }

        /// <summary>
        /// The revocation side. Here the issuer is trusted, so the chain is complete and the only reason left to call
        /// the listener is the revocation list or the OCSP address of the signer certificate. The default asks neither.
        /// </summary>
        [NotOnMacOsFact(NoEvidenceOnMacOs)]
        public void Validate_Should_SendNoRevocationRequest_WithDefaultOptions_ForATrustedChain()
        {
            using var probe = new ConnectionProbe();

            var (signed, issuer) = SignWithCertificatePointingAt(probe);

            using (issuer)
            {
                IPdfSignatureValidator[] validators = [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

                foreach (var validator in validators)
                {
                    var result = Assert.Single(validator.Validate(signed, new PdfValidationOptions { TrustedCertificates = [issuer] }));

                    Assert.True(result.CertificateChainValid);
                    Assert.True(result.IsValid);
                }

                Thread.Sleep(300);

                Assert.Equal(0, probe.Connections);
            }
        }

        /// <summary>The control of the test above: online revocation checking does call the listener.</summary>
        [NotOnMacOsFact(NoEvidenceOnMacOs)]
        public void Validate_Should_ContactTheRevocationAddress_OnlyWhenRevocationCheckingIsOn()
        {
            using var probe = new ConnectionProbe();

            var (signed, issuer) = SignWithCertificatePointingAt(probe);

            using (issuer)
            {
                var options = new PdfValidationOptions
                {
                    TrustedCertificates = [issuer],
                    RevocationMode = X509RevocationMode.Online,
                    UrlRetrievalTimeout = TimeSpan.FromSeconds(5)
                };

                var result = Assert.Single(new MicrosoftPdfSignatureValidator().Validate(signed, options));

                // the listener answers 404: the revocation state is unknown, and unknown is not valid
                Assert.False(result.IsValid);
                Assert.True(probe.WaitForConnection(TimeSpan.FromSeconds(10)), "The chain engine did not ask for the revocation state.");
            }
        }

        /// <summary>A signed document, and the certificate of the issuer that the document leaves out.</summary>
        private static (byte[] Signed, X509Certificate2 Issuer) SignWithCertificatePointingAt(ConnectionProbe probe)
        {
            var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter = DateTimeOffset.UtcNow.AddDays(30);

            // the issuer: used to issue, then left out of the document and of the trusted set
            using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var issuerRequest = new CertificateRequest($"CN=Absent CA {Guid.NewGuid():N}", issuerKey, HashAlgorithmName.SHA256);

            issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            issuerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

            using var issuer = issuerRequest.CreateSelfSigned(notBefore, notAfter);

            var issuerCertificate = X509CertificateLoader.LoadCertificate(issuer.RawData);

            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=Signer With Download Addresses", leafKey, HashAlgorithmName.SHA256);

            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
            leafRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension([probe.Url("ocsp")], [probe.Url("issuer.cer")]));
            leafRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([probe.Url("list.crl")]));

            var serial = RandomNumberGenerator.GetBytes(12);

            serial[0] &= 0x7F;

            using var issued = leafRequest.Create(issuer, notBefore, notAfter, serial);
            using var withKey = issued.CopyWithPrivateKey(leafKey);
            using var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = leaf });

            // the signature itself is genuine
            Assert.True(Assert.Single(new MicrosoftPdfSignatureValidator().Validate(signed, TestPdf.IntegrityOnly)).IsValid);

            return (signed, issuerCertificate);
        }

        /// <summary>A loopback listener that counts the connections made to it and answers each with 404.</summary>
        private sealed class ConnectionProbe : IDisposable
        {
            private static readonly byte[] NotFound = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly ManualResetEventSlim _connected = new();
            private int _connections;

            public ConnectionProbe()
            {
                _listener.Start();
                _ = AcceptAsync();
            }

            public int Connections => Volatile.Read(ref _connections);

            public string Url(string file) => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/{file}";

            public bool WaitForConnection(TimeSpan timeout) => _connected.Wait(timeout);

            public void Dispose() => _listener.Stop();

            private async Task AcceptAsync()
            {
                try
                {
                    while (true)
                    {
                        using var client = await _listener.AcceptTcpClientAsync();

                        Interlocked.Increment(ref _connections);
                        _connected.Set();

                        try
                        {
                            await client.GetStream().WriteAsync(NotFound);
                        }
                        catch (IOException)
                        {
                            // the caller hung up first; the connection is counted
                        }
                    }
                }
                catch (Exception exception) when (exception is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    // the listener was stopped: the test is over
                }
            }
        }
    }
}
