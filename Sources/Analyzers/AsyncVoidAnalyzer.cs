using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD001 - an <c>async void</c> method, local function or lambda.
    ///
    /// <para>An <c>async void</c> has no task to hold its exception: the exception is rethrown on the
    /// captured context, and an unhandled exception there terminates the process of the caller. A library
    /// must never do that to its host. Return <c>Task</c>.</para>
    ///
    /// <para>Async lambdas are checked through the delegate type they convert to: <c>Task.Run(async () =>
    /// ...)</c> binds to <c>Func&lt;Task&gt;</c> and is fine; an async lambda attached to an <c>Action</c>
    /// or an event is async void.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class AsyncVoidAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD001";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "async void",
            messageFormat: "'{0}' is async void - an exception has no task to surface in and is rethrown on the captured context, terminating the host process; return Task instead",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description: "An async void method cannot report failure to its caller: the exception is rethrown on the continuation's context, and an unhandled exception there kills the process. Return Task so the caller can await and catch.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterSyntaxNodeAction(AnalyzeMethod, SyntaxKind.MethodDeclaration, SyntaxKind.LocalFunctionStatement);
            context.RegisterSyntaxNodeAction(
                AnalyzeLambda,
                SyntaxKind.ParenthesizedLambdaExpression,
                SyntaxKind.SimpleLambdaExpression,
                SyntaxKind.AnonymousMethodExpression);
        }

        private static void AnalyzeMethod(SyntaxNodeAnalysisContext context)
        {
            SyntaxTokenList modifiers;
            TypeSyntax returnType;
            SyntaxToken identifier;

            switch (context.Node)
            {
                case MethodDeclarationSyntax method:
                    modifiers = method.Modifiers;
                    returnType = method.ReturnType;
                    identifier = method.Identifier;
                    break;

                case LocalFunctionStatementSyntax local:
                    modifiers = local.Modifiers;
                    returnType = local.ReturnType;
                    identifier = local.Identifier;
                    break;

                default:
                    return;
            }

            if (!modifiers.Any(SyntaxKind.AsyncKeyword))
            {
                return;
            }

            if (returnType is not PredefinedTypeSyntax predefined
                || !predefined.Keyword.IsKind(SyntaxKind.VoidKeyword))
            {
                return;
            }

            context.ReportDiagnostic(Diagnostic.Create(Rule, identifier.GetLocation(), identifier.Text));
        }

        private static void AnalyzeLambda(SyntaxNodeAnalysisContext context)
        {
            var node = context.Node;

            if (node is not AnonymousFunctionExpressionSyntax anonymous
                || !anonymous.AsyncKeyword.IsKind(SyntaxKind.AsyncKeyword))
            {
                return;
            }

            // The syntax says nothing here - `async () => ...` is a Func<Task> against Task.Run and an async
            // void against an Action. Only the delegate it converts to settles it.
            if (context.SemanticModel.GetTypeInfo(node, context.CancellationToken).ConvertedType
                is not INamedTypeSymbol { DelegateInvokeMethod: { } invoke })
            {
                return;
            }

            if (!invoke.ReturnsVoid)
            {
                return;
            }

            context.ReportDiagnostic(Diagnostic.Create(Rule, node.GetLocation(), "async lambda"));
        }
    }
}
