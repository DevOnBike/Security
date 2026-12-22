namespace DevOnBike.Heimdall.Hashing.Abstractions
{
    /// <summary>
    /// Marking interface to clearly point that given implementation is currently recommended
    /// can change any time
    /// <para>
    /// <see cref="Sha256"/> and <see cref="Sha3256Facade"/> carry it today. They give different digests, so a digest
    /// can only be checked with the algorithm that made it: keep <see cref="IHasher.Id"/> with stored digests.
    /// </para>
    /// </summary>
    public interface IRecommendedHasher : IHasher
    {
        
    }    
}

