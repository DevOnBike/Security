using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// What a library says goes into the text of an error as one line of at most 300 characters
    /// (<see cref="LibraryText"/>). The rows below are the rule. The last test reads the sources of the PDF classes,
    /// because for most places no input is known that makes a library write a second line there: a test of
    /// behaviour cannot show that such a place uses the rule.
    /// </summary>
    public sealed class LibraryTextTests
    {
        // the message of an exception, the text of a chain status, and a whole exception inside a text
        private const string OutsideTheRule = @"\.Message\b|\bStatusInformation\b|\.ToString\(\)\s*\}""|\{(exception|ex|cause)\}";

        [Theory]
        [InlineData(null, "")]
        [InlineData("", "")]
        [InlineData("one line", "one line")]
        [InlineData("  one line \r\n", "one line")]
        [InlineData("first\r\n   at Library.Method()", "first")]
        [InlineData("first\nsecond", "first")]
        [InlineData("\n  first\nsecond", "first")]
        [InlineData("first\u2028second", "first")]
        [InlineData("first\u2029second", "first")]
        [InlineData("first\u0085second", "first")]
        [InlineData("first\u001Bsecond", "first")]
        [InlineData("first\u007Fsecond", "first")]
        [InlineData("first\0second", "first")]
        public void OneLine_Should_GiveTheFirstLine(string text, string expected)
        {
            Assert.Equal(expected, LibraryText.OneLine(text));
        }

        [Fact]
        public void OneLine_Should_GiveAtMost300Characters_AndNotHalfOfACharacter()
        {
            Assert.Equal(300, LibraryText.MaxLength);
            Assert.Equal(new string('x', 300), LibraryText.OneLine(new string('x', 301)));
            Assert.Equal(new string('x', 300), LibraryText.OneLine(new string('x', 5000) + "\n"));

            // U+1F511 takes two code units, the characters 300 and 301 of this text: the cut comes before both
            var cut = LibraryText.OneLine(new string('x', 299) + "\U0001F511" + "yy");

            Assert.Equal(new string('x', 299), cut);

            // and the whole character stays where it fits
            Assert.Equal(new string('x', 298) + "\U0001F511", LibraryText.OneLine(new string('x', 298) + "\U0001F511" + "yy"));
        }

        [Fact]
        public void Of_Should_GiveTheFirstLineOfTheMessage_AndTheTypeWhenThatIsEmpty()
        {
            Assert.Equal("first", LibraryText.Of(new FormatException("first\r\n   at Library.Method()")));
            Assert.Equal(nameof(FormatException), LibraryText.Of(new FormatException("\r\n")));
        }

        // The message of an exception and the status text of a chain are the two texts that a library or the platform
        // gives to the PDF classes. Each must go through the rule. This is a search of text, as InteropBoundaryTests is.
        [Fact]
        public void ThePdfClasses_Should_TakeATextOfALibrary_OnlyThroughTheRule()
        {
            // the exception types hold their texts themselves, so the search reads their folder too
            string[] directories = ["PdfSigning", "Certificates", "Exceptions"];
            var sources = directories.SelectMany(x => Directory.EnumerateFiles(Path.Combine(InteropBoundaryTests.LibraryDirectory(), x), "*.cs", SearchOption.AllDirectories))
                .Where(path => Path.GetFileName(path) != "LibraryText.cs")
                .ToList();

            // control: the search reads the files that hold the known places
            Assert.Contains(sources, path => Path.GetFileName(path) == "AbstractPdfSignatureValidator.cs");
            Assert.Contains(sources, path => Path.GetFileName(path) == "InvalidTimestampException.cs");

            var found = new List<string>();
            var viaTheRule = 0;

            foreach (var path in sources)
            {
                var code = InteropBoundaryTests.WithoutComments(File.ReadAllText(path));

                viaTheRule += Regex.Matches(code, @"LibraryText\.(Of|OneLine)\(").Count;

                foreach (Match match in Regex.Matches(code, OutsideTheRule))
                {
                    var before = code[Math.Max(0, match.Index - 40)..match.Index];

                    if (match.Value == "StatusInformation" && before.EndsWith("LibraryText.OneLine(status.", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    found.Add($"{Path.GetFileName(path)}: ...{before.Trim()}{match.Value}");
                }
            }

            Assert.True(found.Count == 0, "a text of a library goes into a text of ours without LibraryText: " + string.Join(" | ", found));

            // control: the places exist (5 in the shared validator, 1 chain status, 1 sub-filter, 2 and 2 in the subclasses, 2 in SignedAttributes, 3 in SignerAlgorithms (3 identifiers of a document on 2 lines), 1 in InvalidTimestampException, 1 in UnsupportedPdfException,
            // 3 identifiers of a PFX file in UnsupportedAlgorithmException)
            Assert.Equal(21, viaTheRule);
        }

        // control of the search itself: it reports the forms that it is for, and not the form that is correct
        [Theory]
        [InlineData("errors.Add($\"failed: {exception.Message}\");", true)]
        [InlineData("var text = status.StatusInformation.Trim();", true)]
        [InlineData("errors.Add($\"failed: {exception}\");", true)]
        [InlineData("return new($\"Malformed PDF: {cause}\", cause);", true)]
        [InlineData("return new(\"Malformed PDF.\", cause);", false)]
        [InlineData("errors.Add($\"failed: {LibraryText.Of(exception)}\");", false)]
        [InlineData("var imprint = token.TimeStampInfo.MessageImprintAlgOid;", false)]
        public void TheSearch_Should_ReportAMessageOutsideTheRule(string line, bool reported)
        {
            Assert.Equal(reported, Regex.IsMatch(line, OutsideTheRule));
        }
    }
}
