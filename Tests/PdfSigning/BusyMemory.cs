using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Native blocks of many sizes that live and go on several threads, as in a server. Without them a small process uses
    /// the memory that a library released again at once, and a dump then does not show what the library left there.
    /// </summary>
    internal sealed class BusyMemory : IDisposable
    {
        private const int BlocksPerThread = 300;

        private readonly ConcurrentBag<IntPtr> _blocks = new();

        /// <summary>Runs <paramref name="action"/> <paramref name="times"/> times on each of four threads, between other work.</summary>
        public void Run(int times, Action action)
        {
            TestThreads.Run(4, thread =>
            {
                var random = new Random(thread);
                var live = new List<IntPtr>();

                for (var i = 0; i < times; i++)
                {
                    for (var n = 0; n < 1000; n++)
                    {
                        live.Add(Marshal.AllocHGlobal(random.Next(16, 6000)));

                        if (live.Count > BlocksPerThread)
                        {
                            var k = random.Next(live.Count);

                            Marshal.FreeHGlobal(live[k]);
                            live.RemoveAt(k);
                        }
                    }

                    action();
                }

                live.ForEach(_blocks.Add); // they stay until after the dump
            });
        }

        public void Dispose()
        {
            while (_blocks.TryTake(out var block))
            {
                Marshal.FreeHGlobal(block);
            }
        }
    }
}
