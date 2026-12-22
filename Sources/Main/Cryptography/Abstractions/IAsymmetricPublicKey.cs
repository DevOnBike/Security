namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Represents a generic public key. <see cref="IAsymmetricKey.Content"/> is DER SubjectPublicKeyInfo, or for
    /// HSS/LMS the RFC 8554 binary encoding of an HSS public key.
    /// </summary>
    public interface IAsymmetricPublicKey : IAsymmetricKey
    {
        
    }
}

