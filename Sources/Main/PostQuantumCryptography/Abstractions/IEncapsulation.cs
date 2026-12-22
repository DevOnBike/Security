namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Defines the contract for a Post-Quantum Key Encapsulation Mechanism (KEM).
    /// A KEM is used to establish a secure shared secret between two parties.
    /// <para>
    /// Implementations: <see cref="MlKemEncapsulation"/> (ML-KEM, FIPS 203, with Bouncy Castle, on every platform),
    /// <c>MicrosoftMlKemEncapsulation</c> (ML-KEM with the .NET class: experimental, diagnostic <c>SYSLIB5006</c>,
    /// and only where <c>MLKem.IsSupported</c> is true) and, in the net11.0 build only, <c>CompositeMlKemEncapsulation</c>
    /// (also experimental). Keys are DER: SubjectPublicKeyInfo and PKCS#8 PrivateKeyInfo.
    /// </para>
    /// <para>
    /// A KEM does not say who the sender was, and its secret is not yet a proof of anything: see
    /// <see cref="IKeyDecapsulator.Decapsulate"/>.
    /// </para>
    /// </summary>
    public interface IEncapsulation : IKeyEncapsulator, IKeyDecapsulator
    {
        
    }
}

