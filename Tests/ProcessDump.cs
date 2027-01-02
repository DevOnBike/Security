using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A full dump of the test process, as a crash handler or a support tool writes it. Another process writes it, so
    /// the test process does not stop its own threads while one of them holds a lock that the writer needs. Linux:
    /// <c>createdump</c> of the .NET runtime, which <c>dotnet-dump</c> and the crash handler of the runtime use.
    /// Windows: <c>MiniDumpWriteDump</c> with full memory, called from Windows PowerShell (<c>createdump.exe</c> of
    /// Windows takes no process of the caller's choice).
    /// </summary>
    /// <remarks>
    /// A tool that steals credentials does the same things. Windows: a PowerShell child process compiles a call of
    /// <c>MiniDumpWriteDump</c> and dumps its parent. Linux: for the time of the dump the test process lets every
    /// process of the same user trace it (<c>PR_SET_PTRACER</c>; the child does not exist yet when the permission
    /// must be there). A security product can refuse or report this; the test then fails, it does not pass. The dump
    /// holds all readable memory of the test process, also its environment: it is written to a directory of its own
    /// under the temporary directory, the caller deletes it, and <see cref="NewFile"/> removes what an earlier run
    /// left behind.
    /// </remarks>
    internal static class ProcessDump
    {
        // Each line is one complete statement: PowerShell runs its input line by line, as if it were typed.
        // In the call, 2 is MiniDumpWithFullMemory: all memory of the process that can be read.
        private const string WindowsScript = """
            $ErrorActionPreference = 'Stop'
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class HeimdallTestDump { [DllImport("dbghelp.dll", SetLastError = true)] public static extern bool MiniDumpWriteDump(IntPtr process, uint processId, IntPtr file, uint dumpType, IntPtr exception, IntPtr userStream, IntPtr callback); }'
            $target = [System.Diagnostics.Process]::GetProcessById($env:HEIMDALL_DUMP_PROCESS)
            $file = [System.IO.File]::Create($env:HEIMDALL_DUMP_FILE)
            $written = [HeimdallTestDump]::MiniDumpWriteDump($target.Handle, [uint32]$target.Id, $file.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero); $code = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            $file.Dispose()
            if (-not $written) { [Console]::Error.WriteLine("MiniDumpWriteDump failed with error $code"); exit 1 }
            exit 0

            """;

        private static readonly TimeSpan Limit = TimeSpan.FromMinutes(3);

        private static readonly string Directory = Path.Combine(Path.GetTempPath(), "heimdall-dump-tests");

        // Linux: prctl is declared with fixed arguments here and with variable arguments in C; the two agree on x64 and Arm64
        public static bool IsPossible => File.Exists(Tool)
            && (OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture is Architecture.X64 or Architecture.Arm64);

        /// <summary>
        /// A path for a new dump, in the directory of these tests. Deletes the dumps there that are older than one
        /// hour: a test process that was stopped during the test could not delete its own.
        /// </summary>
        public static string NewFile()
        {
            System.IO.Directory.CreateDirectory(Directory);

            foreach (var old in System.IO.Directory.EnumerateFiles(Directory, "*.dmp"))
            {
                try
                {
                    if (DateTime.UtcNow - File.GetLastWriteTimeUtc(old) > TimeSpan.FromHours(1))
                    {
                        File.Delete(old);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // another run has it open
                }
            }

            return Path.Combine(Directory, Guid.NewGuid().ToString("N") + ".dmp");
        }

        private static string Tool => OperatingSystem.IsWindows()
            ? Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")
            : OperatingSystem.IsLinux()
                ? Path.Combine(Path.GetDirectoryName(typeof(object).Assembly.Location) ?? "", "createdump")
                : "";

        /// <summary>
        /// Writes the dump to <paramref name="path"/>. Fails the test when the tool fails or does not end in time: a
        /// system that forbids one process to read another is reported as a failure, not as a pass.
        /// </summary>
        public static void WriteFull(string path)
        {
            var allowed = OperatingSystem.IsLinux();

            if (allowed)
            {
                // Linux: a process may be read by its child only after this call (all ones: any process)
                _ = TestNativeMethods.PrCtl(TestNativeMethods.PR_SET_PTRACER, unchecked((nuint)(-1L)), 0, 0, 0);
            }

            var process = Environment.ProcessId.ToString(CultureInfo.InvariantCulture);
            var start = OperatingSystem.IsWindows()
                ? new ProcessStartInfo(Tool, ["-NoProfile", "-NonInteractive", "-Command", "-"]) { RedirectStandardInput = true }
                : new ProcessStartInfo(Tool, ["--full", "-f", path, process]);

            // Linux: createdump stops every thread of this process while it reads it, so this process cannot read a
            // pipe then. The output of createdump goes where the output of the test process goes.
            // Windows: the script writes one short line, and only after the dump.
            start.RedirectStandardOutput = OperatingSystem.IsWindows();
            start.RedirectStandardError = OperatingSystem.IsWindows();
            start.Environment["HEIMDALL_DUMP_PROCESS"] = process;
            start.Environment["HEIMDALL_DUMP_FILE"] = path;

            try
            {
                using var tool = Process.Start(start);

                var output = Task.FromResult("");
                var errors = Task.FromResult("");

                if (OperatingSystem.IsWindows())
                {
                    // both pipes at the same time: a tool that fills one of them does not wait for a reader
                    output = tool.StandardOutput.ReadToEndAsync();
                    errors = tool.StandardError.ReadToEndAsync();

                    // the script goes in through the input, so no policy for script files applies
                    tool.StandardInput.Write(WindowsScript);
                    tool.StandardInput.Close();
                }

                if (!tool.WaitForExit(Limit))
                {
                    tool.Kill(entireProcessTree: true);

                    // the writer holds the file until it is gone; the caller deletes the file after this
                    tool.WaitForExit();

                    Assert.Fail("the dump writer did not end in " + Limit.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " seconds");
                }

                // no path in the message: it has the name of the user in it
                var said = (output.Result + errors.Result).Replace(path, "<the dump file>", StringComparison.OrdinalIgnoreCase);

                Assert.True(tool.ExitCode == 0 && File.Exists(path) && new FileInfo(path).Length > 0, "the dump writer failed with exit code " + tool.ExitCode.ToString(CultureInfo.InvariantCulture) + ": " + said);
            }
            finally
            {
                if (allowed)
                {
                    _ = TestNativeMethods.PrCtl(TestNativeMethods.PR_SET_PTRACER, 0, 0, 0, 0);
                }
            }
        }

        /// <summary>For each needle: is it in the file. Reads the file in parts, so a dump of any size is possible.</summary>
        public static bool[] Contains(string path, params byte[][] needles)
        {
            var found = new bool[needles.Length];
            var overlap = needles.Max(x => x.Length) - 1;
            var buffer = new byte[(4 * 1024 * 1024) + overlap];
            var kept = 0;

            using var file = File.OpenRead(path);

            while (true)
            {
                var read = file.ReadAtLeast(buffer.AsSpan(kept), buffer.Length - kept, throwOnEndOfStream: false);
                var window = buffer.AsSpan(0, kept + read);

                for (var i = 0; i < needles.Length; i++)
                {
                    found[i] = found[i] || window.IndexOf(needles[i]) >= 0;
                }

                if (read < buffer.Length - kept)
                {
                    return found;
                }

                kept = Math.Min(overlap, window.Length);
                window[^kept..].CopyTo(buffer);
            }
        }
    }
}
