using Microsoft.Extensions.Options;

namespace DevOnBike.Security.Tests.Hashing
{
    /// <summary>Behaves normally until <see cref="Armed"/>, then every read throws a non-parse exception.</summary>
    internal sealed class ArmedOptions<T>(T value) : IOptions<T> where T : class
    {
        public bool Armed { get; set; }

        public T Value => Armed ? throw new InvalidOperationException("simulated failure") : value;
    }
}
