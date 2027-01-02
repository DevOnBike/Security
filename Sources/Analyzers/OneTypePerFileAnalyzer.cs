using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD018 - a file declares more than one type, or its name is not the name of the type.
    ///
    /// <para>One file holds one type: a class, a struct, a record, an enum, an interface or a delegate. A reader finds a type
    /// by the name of its file, and a change of one type is a change of one file. A type inside another type is a second
    /// type of the file, also when it is private: give it a file of its own and make it <c>internal</c>.</para>
    ///
    /// <para>Two parts of one <c>partial</c> type in one file are one type. The name of the file is compared with upper and lower
    /// case, because the build on Linux does the same. Without its path (a source that is only in memory) a file has no name
    /// to compare. A file without a type (top-level statements, global usings) is correct.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class OneTypePerFileAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD018";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "more than one type in a file",
            messageFormat: "{0}; one file holds one type, and has its name: move it to '{1}.cs'",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "One file holds one type and has the name of that type.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterSyntaxTreeAction(Analyze);
        }

        private static void Analyze(SyntaxTreeAnalysisContext context)
        {
            var fileName = Path.GetFileNameWithoutExtension(context.Tree.FilePath ?? string.Empty);
            var types = context.Tree.GetRoot(context.CancellationToken)
                .DescendantNodes(x => x is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax)
                .Where(x => NameOf(x) is not null)
                .ToList();
            var outer = types.Where(x => x.Parent is not TypeDeclarationSyntax).ToList();

            // the type that owns the file: the one with its name, or else the first one
            var owner = outer.FirstOrDefault(x => NameOf(x) == fileName) ?? outer.FirstOrDefault();

            foreach (var type in types)
            {
                var name = NameOf(type);

                if (type.Parent is TypeDeclarationSyntax container)
                {
                    Report(type, $"'{name}' is declared inside '{NameOf(container)}'");
                }
                else if (!IsPartOf(type, owner))
                {
                    Report(type, $"'{name}' is in the file of '{NameOf(owner)}'");
                }
            }

            if (owner is not null && fileName.Length > 0 && NameOf(owner) != fileName)
            {
                Report(owner, $"'{NameOf(owner)}' is in a file with the name '{fileName}'");
            }

            void Report(SyntaxNode type, string what)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, IdentifierOf(type).GetLocation(), what, NameOf(type)));
            }
        }

        // a class with one type parameter and a class of the same name without one are two types
        private static bool IsPartOf(SyntaxNode type, SyntaxNode owner)
        {
            return type == owner
                || (type is TypeDeclarationSyntax part && owner is TypeDeclarationSyntax whole
                    && part.Identifier.ValueText == whole.Identifier.ValueText
                    && part.Arity == whole.Arity
                    && part.Modifiers.Any(SyntaxKind.PartialKeyword));
        }

        private static string NameOf(SyntaxNode node)
        {
            var identifier = IdentifierOf(node);

            // an extension block is a type declaration for the parser, and it has no name
            return string.IsNullOrEmpty(identifier.ValueText) ? null : identifier.ValueText;
        }

        private static SyntaxToken IdentifierOf(SyntaxNode node)
        {
            return node switch
            {
                BaseTypeDeclarationSyntax type => type.Identifier,
                DelegateDeclarationSyntax type => type.Identifier,
                _ => default
            };
        }
    }
}
