using BenchmarkDotNet.Running;

namespace Benchmarks
{
    internal static class Program
    {
        private static void Main(string[] args)
        {
            // "dotnet run -c Release -f net10.0 -- --filter *XChaCha*" picks the benchmarks (see run.cmd);
            // without arguments BenchmarkDotNet lists the classes and asks.
            BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
        }
    }
}