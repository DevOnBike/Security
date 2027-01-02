using System.Reflection;
using System.Runtime.CompilerServices;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace DevOnBike.Security.Tests.Randomization
{
    /// <summary>
    /// <see cref="RecommendedSecureRandom"/> is where the keys of the Bouncy Castle based classes come from. Two copies of
    /// one process state (a virtual machine or a container started from a snapshot, a forked process) must not produce
    /// the same keys, so the generator must take entropy from the operating system, which a copy of the memory does not
    /// repeat. These tests make such a copy and compare.
    /// </summary>
    public sealed class RecommendedSecureRandomTests
    {
        [Fact]
        public void Instance_Should_NotRepeatItsOutput_InACopyOfTheProcessState()
        {
            // one output first: the generator makes its DRBG at the first call, and the copy must hold a DRBG that has its
            // seed, or the test shows only that two new generators differ
            RecommendedSecureRandom.Instance.NextBytes(new byte[1]);

            var twin = DeepCopy(RecommendedSecureRandom.Instance);

            var first = new byte[32];
            var second = new byte[32];

            RecommendedSecureRandom.Instance.NextBytes(first);
            twin.NextBytes(second);

            Assert.NotEqual(first, second);
        }

        // Control: the copy does carry everything a deterministic generator needs. This is the construction the library
        // had before 11.3.0, where the "entropy source" was a SHA-256 generator seeded from the operating system once.
        [Fact]
        public void ACopy_Should_RepeatTheOutput_OfAGeneratorThatReadsTheOperatingSystemOnlyOnce()
        {
            var cipher = AesUtilities.CreateEngine();
            var seededOnce = new SP800SecureRandomBuilder(new BasicEntropySourceProvider(new SecureRandom(), true))
                .SetPersonalizationString("DevOnBike.Heimdall"u8.ToArray())
                .BuildCtr(cipher, 256, new byte[cipher.GetBlockSize()], true);

            seededOnce.NextBytes(new byte[1]);

            var twin = DeepCopy(seededOnce);

            var first = new byte[32];
            var second = new byte[32];

            seededOnce.NextBytes(first);
            twin.NextBytes(second);

            Assert.Equal(first, second);
        }

        [Fact]
        public void EntropyGenerator_Should_BeTheOneOfTheOperatingSystem()
        {
            Assert.IsType<CryptoApiRandomGenerator>(RecommendedSecureRandom.CreateEntropyGenerator());
        }

        /// <summary>
        /// Copies an object of Bouncy Castle with everything it refers to inside Bouncy Castle: every field, arrays by value.
        /// Objects of the runtime (the random number generator of the operating system among them) are shared, as the
        /// operating system is shared by two copies of a process image.
        /// </summary>
        private static T DeepCopy<T>(T root) where T : class =>
            (T)Copy(root, new Dictionary<object, object>(ReferenceEqualityComparer.Instance));

        private static object Copy(object source, Dictionary<object, object> seen)
        {
            if (source is null)
            {
                return null;
            }

            var type = source.GetType();

            if (type.IsPrimitive || type.IsEnum || source is string)
            {
                return source;
            }

            if (seen.TryGetValue(source, out var known))
            {
                return known;
            }

            if (source is Array array)
            {
                var copy = (Array)array.Clone();

                seen[source] = copy;

                if (!type.GetElementType()!.IsPrimitive)
                {
                    Assert.Equal(1, array.Rank);

                    for (var i = 0; i < array.Length; i++)
                    {
                        copy.SetValue(Copy(array.GetValue(i), seen), i);
                    }
                }

                return copy;
            }

            if (type.Assembly != typeof(SecureRandom).Assembly)
            {
                return source;
            }

            var clone = RuntimeHelpers.GetUninitializedObject(type);

            seen[source] = clone;

            for (var current = type; current is not null && current != typeof(object); current = current.BaseType)
            {
                const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

                foreach (var field in current.GetFields(flags))
                {
                    field.SetValue(clone, Copy(field.GetValue(source), seen));
                }
            }

            return clone;
        }
    }
}
