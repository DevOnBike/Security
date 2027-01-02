using System.Collections.Concurrent;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// Runs one body on several threads that start at the same moment, for the tests that look for a race. An
    /// exception that leaves a thread stops the test process, so each thread keeps its exception and the test fails
    /// with it after all threads ended.
    /// </summary>
    internal static class TestThreads
    {
        /// <summary>The time that all threads of one run have together. A run that is correct needs seconds.</summary>
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(120);

        /// <summary>
        /// Starts <paramref name="count"/> threads, runs <paramref name="whileTheyRun"/> on the calling thread when
        /// they all run, and returns when all ended. The body gets the number of its thread, from zero.
        /// </summary>
        public static void Run(int count, Action<int> body, Action whileTheyRun = null)
        {
            var failures = new ConcurrentQueue<Exception>();
            var ready = 0;
            var go = false;

            var threads = Enumerable.Range(0, count).Select(number => new Thread(() =>
            {
                try
                {
                    // A barrier wakes its threads one after the other, which is too slow for a race of some
                    // nanoseconds. So each thread says that it runs and then spins until all of them do.
                    Interlocked.Increment(ref ready);
                    SpinUntil(() => Volatile.Read(ref go));
                    body(number);
                }
                catch (Exception e)
                {
                    failures.Enqueue(e);
                }
            })
            { IsBackground = true }).ToArray();

            foreach (var thread in threads)
            {
                thread.Start();
            }

            SpinUntil(() => Volatile.Read(ref ready) == count);
            Volatile.Write(ref go, true);

            var deadline = DateTime.UtcNow + Limit;
            int ended;

            try
            {
                whileTheyRun?.Invoke();
            }
            finally
            {
                ended = threads.Count(thread => thread.Join(Remaining(deadline)));
            }

            // the text of the first failure is in the message: a count of failures says nothing about the defect
            Assert.True(
                failures.IsEmpty,
                failures.Count + " of " + count + " threads failed; the first failure: " + failures.FirstOrDefault());

            Assert.True(ended == count, "only " + ended + " of " + count + " threads ended in " + Limit.TotalSeconds + " seconds");
        }

        /// <summary>
        /// Bytes that depend on the seed only. The constants are not those of the tests that search a dump of the
        /// process: a pattern of these tests must never be one that a dump test looks for.
        /// </summary>
        public static void Fill(Span<byte> bytes, int seed)
        {
            var x = ((ulong)(uint)seed * 0xC2B2AE3D27D4EB4FUL) + 0x165667B19E3779F9UL;

            for (var i = 0; i < bytes.Length; i++)
            {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                bytes[i] = (byte)(x >> 32);
            }
        }

        /// <summary>A new array with the bytes of <see cref="Fill"/>.</summary>
        public static byte[] Pattern(int length, int seed)
        {
            var bytes = new byte[length];

            Fill(bytes, seed);

            return bytes;
        }

        // SpinWait gives the processor away when there are fewer processors than threads, so the wait ends there too
        private static void SpinUntil(Func<bool> condition)
        {
            var wait = new SpinWait();

            while (!condition())
            {
                wait.SpinOnce(sleep1Threshold: -1);
            }
        }

        private static TimeSpan Remaining(DateTime deadline)
        {
            var left = deadline - DateTime.UtcNow;

            return left > TimeSpan.Zero ? left : TimeSpan.Zero;
        }
    }
}
