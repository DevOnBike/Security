using DevOnBike.Heimdall.Analyzers;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// HMD015: the text of a <c>DebuggerDisplay</c> attribute is one private property or field of the type that has the
    /// attribute. The rule is an error in the library, in the tests and in the benchmark.
    /// </summary>
    public sealed class DebuggerDisplayAnalyzerTests
    {
        private const string Prelude = "using System; using System.Diagnostics; ";

        [Theory]
        // the three texts that the library had before the rule
        [InlineData("[DebuggerDisplay(\"Length = {Length}, Protection = {Protection}\")] class C { public int Length => 1; public int Protection => 2; }")]
        [InlineData("[DebuggerDisplay(\"Length = {Length}\")] class C { public int Length => 1; }")]
        // one name, and the member is not private
        [InlineData("[DebuggerDisplay(\"{Length}\")] class C { public int Length => 1; }")]
        [InlineData("[DebuggerDisplay(\"{Length}\")] class C { internal int Length => 1; }")]
        [InlineData("[DebuggerDisplay(\"{Length}\")] class C { protected int Length => 1; }")]
        [InlineData("[DebuggerDisplay(\"{_length}\")] class C { internal int _length = 1; }")]
        // text beside a private member
        [InlineData("[DebuggerDisplay(\"C: {Text,nq}\")] class C { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text,nq} \")] class C { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Left}{Right}\")] class C { private int Left => 1; private int Right => 2; }")]
        // an expression
        [InlineData("[DebuggerDisplay(\"{Text.Length}\")] class C { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{this.Text}\")] class C { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Show()}\")] class C { private string Show() => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Show}\")] class C { private string Show() => \"a\"; }")]
        // a name that does not exist here: a changed name, another case, the member of another type
        [InlineData("[DebuggerDisplay(\"{Text,nq}\")] class C { private string Shown => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{text,nq}\")] class C { private string Text => \"a\"; }")]
        [InlineData("class B { private string Text => \"a\"; } [DebuggerDisplay(\"{Text,nq}\")] class C : B { }")]
        [InlineData("[DebuggerDisplay(\"{Text,nq}\")] class C { class Inner { private string Text => \"a\"; } }")]
        [InlineData("[DebuggerDisplay(\"{length}\")] class C(int length) { public int Twice => length * 2; }")]
        // nothing to read
        [InlineData("[DebuggerDisplay(\"a secret\")] class C { }")]
        [InlineData("[DebuggerDisplay(\"\")] class C { }")]
        [InlineData("[DebuggerDisplay(null)] class C { }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] class C { private string Text { set { } } }")]
        // other kinds of type, and a part of a type
        [InlineData("[DebuggerDisplay(\"{Length}\")] struct S { public int Length => 1; }")]
        [InlineData("[DebuggerDisplay(\"{Length}\")] record R(int Length);")]
        [InlineData("[DebuggerDisplay(\"{Length}\")] partial class C { } partial class C { public int Length => 1; }")]
        // the named arguments
        [InlineData("[DebuggerDisplay(\"{Text}\", Name = \"{Key}\")] class C { private string Text => \"a\"; public int Key => 1; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\", Type = \"C of {Key}\")] class C { private string Text => \"a\"; private int Key => 1; }")]
        public async Task ATextThatIsNotOnePrivateMember_Should_Report(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new DebuggerDisplayAnalyzer(), Prelude + type);

            // Assert
            Assert.Equal([DebuggerDisplayAnalyzer.DiagnosticId], ids);
        }

        [Theory]
        [InlineData("[DebuggerDisplay(\"{DebuggerDisplay,nq}\")] class C { private string DebuggerDisplay => \"a\"; }")]
        [InlineData("[DebuggerDisplay($\"{{{nameof(DebuggerDisplay)},nq}}\")] class C { private string DebuggerDisplay => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] class C { private string Text { get; set; } }")]
        [InlineData("[DebuggerDisplay(\"{ Text , nq }\")] class C { string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{_text}\")] class C { private readonly string _text = \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] class C { private static string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] struct S { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] record R(int Length) { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] partial class C { } partial class C { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\")] class C<T> { private string Text => \"a\"; }")]
        [InlineData("[DebuggerDisplay(\"{Text}\", Name = \"{Key}\", Type = \"a box\")] class C { private string Text => \"a\"; private int Key => 1; }")]
        // no attribute, an attribute of another namespace, and the targets that cannot declare the member
        [InlineData("class C { public int Length => 1; }")]
        [InlineData("namespace Own { class DebuggerDisplayAttribute(string text) : Attribute { public string Text => text; } [Own.DebuggerDisplay(\"{Length}\")] class C { public int Length => 1; } }")]
        [InlineData("[DebuggerDisplay(\"a colour\")] enum E { Red }")]
        [InlineData("[DebuggerDisplay(\"a call\")] delegate void D();")]
        public async Task OnePrivateMember_AndOtherTargets_Should_StaySilent(string type)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new DebuggerDisplayAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(ids);
        }

        [Fact]
        public async Task TwoAttributes_Should_BeReadEach()
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(
                new DebuggerDisplayAnalyzer(),
                Prelude + "[DebuggerDisplay(\"{A}\")] [DebuggerDisplay(\"{B}\")] class C { public int A => 1; public int B => 2; }");

            // Assert
            Assert.Equal(2, ids.Count);
        }

        [Fact]
        public async Task TheMessage_Should_NameTheTypeAndTheText_AndTheCorrectForm()
        {
            // Act
            var message = Assert.Single(await AnalyzerHarness.RunMessagesAsync(
                new DebuggerDisplayAnalyzer(),
                Prelude + "[DebuggerDisplay(\"Length = {Length}\")] class Box { public int Length => 1; }"));

            // Assert
            Assert.Contains("'Box' is \"Length = {Length}\"", message, StringComparison.Ordinal);
            Assert.Contains("\"{DebuggerDisplay,nq}\"", message, StringComparison.Ordinal);
        }
    }
}
