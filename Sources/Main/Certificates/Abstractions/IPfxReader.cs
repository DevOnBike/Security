using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Certificates.Abstractions
{
    /// <summary>
    /// Reads a certificate with its private key from a PFX file (PKCS #12). The private key goes into a
    /// <see cref="SecretVault"/>, and no copy of it stays in ordinary memory: each buffer that holds it on the way is wiped.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The file must have a MAC that its password makes, and exactly one private key. It can come from a user of the application: its
    /// size, its iteration counts and its number of certificates have limits. Bytes after the PFX structure are ignored.
    /// </para>
    /// <para>
    /// <b>The result is no proof that the sender has the private key of the certificate.</b> The reader compares the public key
    /// of the certificate with the one that the file states for the private key, and whoever writes the file can state a
    /// false one. Before you accept a file as the identity of its sender, sign something with the key and verify it with
    /// the certificate.
    /// </para>
    /// <para>
    /// <b>The file and its password together are the private key.</b> Do not keep both in the memory of the process after the
    /// call. The objects of the platform or of Bouncy Castle that derived a key from the password can keep that derived key,
    /// and it opens the private key for a person who has the file too. Some files hold the private key without an encryption: then
    /// the array that you give holds it, and you wipe that array. The overload with a path wipes its own.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// using var vault = SecretVault.Create();
    /// using var invoice = new MicrosoftPfxReader().Read("invoice.pfx", password, vault);
    ///
    /// var options = new PdfSigningOptions { Certificate = invoice.Certificate, PrivateKey = invoice.PrivateKey };
    /// </code>
    /// </example>
    public interface IPfxReader
    {
        /// <summary>Reads the bytes of a PFX file.</summary>
        /// <param name="pfx">The content of the file.</param>
        /// <param name="password">
        /// The password as its UTF-8 bytes, 1024 at most. A secret of length 0 means that the file has no password: <c>new Secret([])</c>,
        /// because a vault does not seal an empty secret.
        /// </param>
        /// <param name="vault">The vault that gets the private key. It must live longer than the result.</param>
        /// <returns>The certificate, its private key and the other certificates. The caller disposes the result.</returns>
        /// <exception cref="InvalidPfxException">
        /// The password is wrong, or the file is damaged, exceeds a limit, has no MAC, no private key or more than one, or no
        /// certificate for the key.
        /// </exception>
        /// <exception cref="UnsupportedAlgorithmException">The file uses an algorithm or a form of protection that this library does not read.</exception>
        /// <exception cref="UnsupportedPlatformException">The platform does not have the older cipher of the file (<see cref="MicrosoftPfxReader"/> only).</exception>
        /// <exception cref="ArgumentException">The password is not UTF-8, or is too long.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="SecretProtectionException">The system refused to open the pages of the master key of the vault.</exception>
        PfxContents Read(byte[] pfx, ISecret password, SecretVault vault);

        /// <summary>Reads a PFX file. The parameters, the result and the exceptions are those of the other overload, with those of a file access.</summary>
        /// <param name="path">The path of the file.</param>
        /// <param name="password">The password as its UTF-8 bytes.</param>
        /// <param name="vault">The vault that gets the private key.</param>
        PfxContents Read(string path, ISecret password, SecretVault vault);
    }
}
