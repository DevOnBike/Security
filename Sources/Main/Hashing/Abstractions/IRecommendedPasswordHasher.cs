namespace DevOnBike.Heimdall.Hashing.Abstractions
{
    /// <summary>
    /// Marking interface to clearly point that given implementation is currently recommended
    /// can change any time
    /// <para>
    /// <see cref="Argon2idPasswordHasher"/> carries it today. A hasher verifies only the records of its own
    /// algorithm, so when the recommendation changes, keep the earlier hasher for the records that exist.
    /// </para>
    /// </summary>
    public interface IRecommendedPasswordHasher : IPasswordHasher
    {
        
    }    
}

