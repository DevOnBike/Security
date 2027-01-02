using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The library allows <c>unsafe</c> code for two files only (AGENTS.md): the declarations of the system calls and
    /// the span over the pages of a protected secret. The first test reads the sources, so a third file is a failed
    /// test and not a finding of a later review. It is a search of text for names, not a proof. The second test reads
    /// the built library, where a call of the system cannot hide behind another spelling.
    /// </summary>
    public sealed class InteropBoundaryTests
    {
        private static readonly string[] Allowed = ["SecretPages.cs", "UnsafeNativeMethods.cs"];

        // Code that works with addresses or calls the system. The type names have no dot after them, so an alias or
        // "using static" of such a type is found too. Comments are taken out before the search; strings are not.
        private static readonly Regex Interop = new(
            @"\bunsafe\b|\bfixed\s*\(|\bextern\b|\b(?:Dll|Library)Import(?:Attribute)?\b|\b(?:Memory|Collections)?Marshal\b|\bUnsafe\b|\bUnsafeAccessor(?:Attribute)?\b|\bNativeMemory\b|\bNativeLibrary\b|\bGCHandle\b",
            RegexOptions.CultureInvariant);

        [Fact]
        public void OnlyTwoFilesOfTheLibrary_Should_WorkWithAddresses_OrCallTheSystem()
        {
            // Arrange
            var library = LibraryDirectory();
            var sources = Directory.EnumerateFiles(library, "*.cs", SearchOption.AllDirectories)
                .Where(path => !path.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                    && !path.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                .ToArray();

            // Act
            var found = sources
                .Where(path => Interop.IsMatch(WithoutComments(File.ReadAllText(path))))
                .Select(Path.GetFileName)
                .Order(StringComparer.Ordinal)
                .ToArray();

            // Assert: the search reads the library, finds the two files, and no other
            Assert.True(sources.Length > 50, "the search did not find the sources of the library");
            Assert.Equal(Allowed, found);
        }

        [Fact]
        public void EveryCallOfTheSystem_Should_BeDeclaredInOneClass()
        {
            // Arrange
            const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;

            // Act: every method of the built library that is an import of a native function
            var imports = typeof(ProtectedSecret).Assembly.GetTypes()
                .SelectMany(type => type.GetMethods(all))
                .Where(method => method.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
                .ToArray();

            // Assert: the search finds the imports of the pages (5 of Windows, 6 of the C library), and no other class has one
            Assert.True(imports.Length >= 11, "the search found " + imports.Length + " imports: it does not see the calls of the pages");
            Assert.All(imports, method => Assert.Equal("DevOnBike.Heimdall.Primitives.UnsafeNativeMethods", method.DeclaringType?.FullName));
        }

        [Theory]
        [InlineData("public unsafe Span<byte> Bytes => new((void*)_secret, _length);", true)]
        [InlineData("fixed (byte* p = bytes) { }", true)]
        [InlineData("[DllImport(\"libc\")] static extern int mlock(nint a, nuint b);", true)]
        [InlineData("[DllImportAttribute(\"libc\")] private static partial int F();", true)]
        [InlineData("[LibraryImport(\"libc\")] private static partial int F();", true)]
        [InlineData("[LibraryImportAttribute(\"libc\")] private static partial int F();", true)]
        [InlineData("static extern int mlock(nint a, nuint b);", true)]
        [InlineData("var pointer = Marshal.AllocHGlobal(32);", true)]
        [InlineData("using static System.Runtime.InteropServices.Marshal;", true)]
        [InlineData("using M = System.Runtime.InteropServices.MemoryMarshal;", true)]
        [InlineData("ref var first = ref MemoryMarshal.GetReference(span);", true)]
        [InlineData("var span = CollectionsMarshal.AsSpan(list);", true)]
        [InlineData("ref var x = ref Unsafe.AsRef<byte>(null);", true)]
        [InlineData("[UnsafeAccessor(UnsafeAccessorKind.Field, Name = \"_items\")] static extern ref byte[] F(List<byte> l);", true)]
        [InlineData("var p = NativeMemory.Alloc(32);", true)]
        [InlineData("var h = NativeLibrary.Load(\"libc\");", true)]
        [InlineData("var handle = GCHandle.Alloc(bytes, GCHandleType.Pinned);", true)]
        [InlineData("var open = \"/*\"; var p = Marshal.AllocHGlobal(1); var close = \"*/\";", true)]
        [InlineData("var quote = '\"'; var p = NativeMemory.Alloc(1); // \"", true)]
        [InlineData("var text = @\"a \"\" /* \"; var h = GCHandle.Alloc(x); /* */", true)]
        [InlineData("// The library compiles without unsafe blocks.", false)]
        [InlineData("/// <summary>No <c>unsafe</c> code, no <c>fixed</c> (statement).</summary>", false)]
        [InlineData("var x = 1; /* unsafe is not used, and Marshal is not used */", false)]
        [InlineData("Span<byte> buffer = stackalloc byte[32];", false)]
        [InlineData("UnsafeNativeMethods.VirtualLock(address, size);", false)]
        [InlineData("var marshalled = Marshaller.Create();", false)]
        public void TheSearch_Should_FindInteropInCode_AndNotInComments(string line, bool expected)
        {
            Assert.Equal(expected, Interop.IsMatch(WithoutComments(line)));
        }

        // Takes the comments out and keeps everything else, also the text of strings: a comment mark inside a string
        // hides no code, and a name inside a string is reported (no string of the library has one).
        internal static string WithoutComments(string source)
        {
            var text = new StringBuilder(source.Length);
            var i = 0;

            while (i < source.Length)
            {
                var c = source[i];
                var next = i + 1 < source.Length ? source[i + 1] : '\0';

                if (c == '/' && next == '/')
                {
                    var end = source.IndexOf('\n', i);

                    i = end < 0 ? source.Length : end;
                    text.Append(' ');
                }
                else if (c == '/' && next == '*')
                {
                    var end = source.IndexOf("*/", i + 2, StringComparison.Ordinal);

                    i = end < 0 ? source.Length : end + 2;
                    text.Append(' ');
                }
                else if (c == '"')
                {
                    var end = EndOfString(source, i);

                    text.Append(source, i, end - i);
                    i = end;
                }
                else if (c == '\'')
                {
                    // a character literal: 'x', or '\x' with one escaped character
                    var end = Math.Min(source.Length, i + (next == '\\' ? 4 : 3));

                    text.Append(source, i, end - i);
                    i = end;
                }
                else
                {
                    text.Append(c);
                    i++;
                }
            }

            return text.ToString();
        }

        // The index after the string that starts at the quote at <paramref name="start"/>.
        private static int EndOfString(string source, int start)
        {
            var quotes = 0;

            while (start + quotes < source.Length && source[start + quotes] == '"')
            {
                quotes++;
            }

            if (quotes >= 3)
            {
                // a raw string ends with the same number of quotes
                var end = source.IndexOf(new string('"', quotes), start + quotes, StringComparison.Ordinal);

                return end < 0 ? source.Length : end + quotes;
            }

            var verbatim = (start >= 1 && source[start - 1] == '@') || (start >= 2 && source[start - 1] == '$' && source[start - 2] == '@');

            for (var i = start + 1; i < source.Length; i++)
            {
                if (verbatim && source[i] == '"' && i + 1 < source.Length && source[i + 1] == '"')
                {
                    i++;
                }
                else if (!verbatim && source[i] == '\\')
                {
                    i++;
                }
                else if (source[i] == '"' || (!verbatim && source[i] == '\n'))
                {
                    return i + 1;
                }
            }

            return source.Length;
        }

        internal static string LibraryDirectory()
        {
            for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
            {
                var candidate = Path.Combine(directory.FullName, "Sources", "Main");

                if (File.Exists(Path.Combine(candidate, "Main.csproj")))
                {
                    return candidate;
                }
            }

            throw new DirectoryNotFoundException("Sources/Main was not found above " + AppContext.BaseDirectory);
        }
    }
}
