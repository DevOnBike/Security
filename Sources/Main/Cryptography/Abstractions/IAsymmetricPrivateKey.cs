namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Represents a generic private key. <see cref="IAsymmetricKey.Content"/> is secret: DER PKCS#8 PrivateKeyInfo, or
    /// for HSS/LMS Bouncy Castle's binary encoding of the key state, which also carries the signature counter.
    /// <para>
    /// Dispose the key when it is no longer needed. <see cref="Contracts.AsymmetricPrivateKey"/> then overwrites
    /// <see cref="IAsymmetricKey.Content"/> with zeros, so the key cannot be used afterwards.
    /// </para>
    /// </summary>
    public interface IAsymmetricPrivateKey : IAsymmetricKey, IDisposable
    {
        
    }
}

