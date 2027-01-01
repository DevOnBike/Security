using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD006 - a value that is a secret by its name gets a new ordinary <c>byte[]</c>.
    ///
    /// <para>The garbage collector moves an ordinary array when it compacts the heap, and the bytes at the earlier
    /// address stay until something else overwrites them. A wipe then clears one copy of two. The library takes such
    /// arrays from <c>SecretBytes</c> (a secret that a method returns or passes on) or <c>SafeByteArray.Create</c>
    /// (a buffer inside one method): both allocate where nothing moves, and the tests of the repository see every
    /// buffer that comes from them.</para>
    ///
    /// <para>The rule reads the NAME that receives the array: a local, a field, a property, a parameter of a call, or
    /// the method or property that returns it. The name is split into words (<c>sharedSecret</c>, <c>IKMBytes</c>,
    /// <c>_session_key</c>). It is a secret when it has one of <see cref="SecretWords"/> and none of
    /// <see cref="NotSecretWords"/>; <c>public</c> makes it public before all other words. In a tuple the name of
    /// each element is read. The rule then reports these sources of the array: <c>new byte[n]</c>, and a call of a method of
    /// the platform or of another library that returns a byte array (<c>ToArray()</c>, <c>Clone()</c>,
    /// <c>Encoding.GetBytes</c>, <c>RandomNumberGenerator.GetBytes</c>, <c>ExportPkcs8PrivateKey()</c>,
    /// <c>GetEncoded()</c> of Bouncy Castle), also behind <c>await</c> and <c>?.</c>, a collection expression, and a
    /// range of an array. The rule takes every array from outside as an ordinary one, except that of
    /// <c>GC.AllocateArray</c> and <c>GC.AllocateUninitializedArray</c> with <c>pinned: true</c>; so it also reports a
    /// method that only passes an existing array through (<c>Interlocked.Exchange</c>). For an array that
    /// another library made, the correct shape is <c>SecretBytes.Own(call())</c>: it moves the bytes and wipes the
    /// array of that library.</para>
    ///
    /// <para>It works by name, so it has two limits. A secret under a neutral name (<c>buffer</c>, <c>output</c>)
    /// passes; and a value that is not a secret under a secret name is reported: give it the name of what it holds,
    /// or write a pragma with the reason. The rule also does not follow a value: an array that a local with a
    /// neutral name receives and a method then returns is not reported, and a call of a method of this compilation
    /// is not reported (the rule reads the body of that method, where it makes its array).</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class SecretInOrdinaryArrayAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD006";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "secret bytes in an array that can move",
            messageFormat:
                "'{0}' is a secret by its name, and '{1}' puts it in an array that the garbage collector can move, "
                + "so a wipe can leave a copy behind; take the array from SecretBytes or SafeByteArray.Create, or "
                + "give the value the name of what it holds",
            category: "Security",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "Key material belongs in a buffer that the garbage collector never moves. The rule reports a new "
                + "ordinary byte array that goes to a local, a field, a property, a parameter or a return value "
                + "whose name says that it holds a secret.");

        /// <summary>A word that makes a name the name of a secret.</summary>
        private static readonly ImmutableHashSet<string> SecretWords = ImmutableHashSet.Create(
            "key", "keys", "subkey", "secret", "secrets", "seed", "password", "passwords", "passphrase",
            "ikm", "prk", "okm", "dek", "kek", "cek", "private");

        /// <summary>
        /// A word that says the value is about a secret and is not the secret: it is protected already
        /// (<c>wrappedKey</c>), or it describes the secret (<c>keyId</c>, <c>passwordSalt</c>).
        /// </summary>
        private static readonly ImmutableHashSet<string> NotSecretWords = ImmutableHashSet.Create(
            "wrapped", "encrypted", "encapsulated", "encapsulation", "id", "identifier", "label", "name", "hash", "digest",
            "fingerprint", "length", "size", "usage", "algorithm", "oid", "salt", "nonce", "tag", "index", "count", "type");

        /// <summary>
        /// For the name of a method or property only: the verb says that the result is the protected form
        /// (<c>WrapKey</c>, <c>HashPassword</c>). A local named <c>keyToWrap</c> is still the key.
        /// </summary>
        private static readonly ImmutableHashSet<string> NotSecretVerbs = ImmutableHashSet.Create(
            "wrap", "encrypt", "encapsulate", "hash", "verify", "validate");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var own = context.Compilation.Assembly;
            var collector = context.Compilation.GetTypeByMetadataName("System.GC");

            context.RegisterOperationAction(
                x => Analyze(x, own, collector),
                OperationKind.VariableDeclarator,
                OperationKind.SimpleAssignment,
                OperationKind.CoalesceAssignment,
                OperationKind.FieldInitializer,
                OperationKind.PropertyInitializer,
                OperationKind.Argument,
                OperationKind.Return);
        }

        private static void Analyze(OperationAnalysisContext context, IAssemblySymbol own, INamedTypeSymbol collector)
        {
            string name;
            IOperation value;
            var isMember = false;

            switch (context.Operation)
            {
                case IVariableDeclaratorOperation declarator:
                    (name, value) = (declarator.Symbol.Name, declarator.GetVariableInitializer()?.Value);
                    break;
                case IAssignmentOperation assignment:
                    (name, value) = (TargetName(assignment.Target), assignment.Value);
                    break;
                case IFieldInitializerOperation field:
                    (name, value) = (field.InitializedFields.FirstOrDefault()?.Name, field.Value);
                    break;
                case IPropertyInitializerOperation property:
                    (name, value) = (property.InitializedProperties.FirstOrDefault()?.Name, property.Value);
                    break;
                case IArgumentOperation argument:
                    (name, value) = (argument.Parameter?.Name, argument.Value);
                    break;
                case IReturnOperation returned:
                    (name, value, isMember) = (ReturningMember(returned, context.ContainingSymbol), returned.ReturnedValue, true);
                    break;
                default:
                    return;
            }

            if (name == null || value == null)
            {
                return;
            }

            // a tuple: each element has a name of its own, in the type that the tuple goes to
            if (Unwrap(value) is ITupleOperation tuple)
            {
                var names = (value.Type as INamedTypeSymbol)?.TupleElements ?? default;

                for (var i = 0; !names.IsDefaultOrEmpty && i < names.Length && i < tuple.Elements.Length; i++)
                {
                    Check(context, names[i].Name, isMember: false, tuple.Elements[i], own, collector);
                }

                return;
            }

            Check(context, name, isMember, value, own, collector);
        }

        private static void Check(OperationAnalysisContext context, string name, bool isMember, IOperation value, IAssemblySymbol own, INamedTypeSymbol collector)
        {
            if (!IsSecretName(name, isMember))
            {
                return;
            }

            var source = OrdinaryArray(value, own, collector);

            if (source != null)
            {
                context.ReportDiagnostic(Diagnostic.Create(Rule, source.Syntax.GetLocation(), name, Describe(source)));
            }
        }

        private static string TargetName(IOperation target)
        {
            return target switch
            {
                ILocalReferenceOperation local => local.Local.Name,
                IParameterReferenceOperation parameter => parameter.Parameter.Name,
                IMemberReferenceOperation member => member.Member.Name,
                _ => null
            };
        }

        /// <summary>
        /// The name of the method, property or local function that a <c>return</c> belongs to. A lambda has no name
        /// of its own, and the name of the method around it says nothing about what the lambda returns.
        /// </summary>
        private static string ReturningMember(IOperation returned, ISymbol containing)
        {
            for (var parent = returned.Parent; parent != null; parent = parent.Parent)
            {
                if (parent is ILocalFunctionOperation local)
                {
                    return local.Symbol.Name;
                }

                if (parent is IAnonymousFunctionOperation)
                {
                    return null;
                }
            }

            // the getter of a property Key is get_Key: the same words
            return containing is IMethodSymbol method ? method.Name : null;
        }

        private static bool IsSecretName(string name, bool isMember)
        {
            var words = Words(name);

            if (words.Contains("public") || words.Contains("pub"))
            {
                return false;
            }

            return words.Any(SecretWords.Contains)
                && !words.Any(NotSecretWords.Contains)
                && !(isMember && words.Any(NotSecretVerbs.Contains));
        }

        /// <summary>
        /// The words of an identifier in lower case. A word ends at a character that is not a letter, before a
        /// capital that follows a small letter, and before the last capital of a run of capitals that a small
        /// letter follows (<c>IKMBytes</c> is <c>ikm</c>, <c>bytes</c>). So <c>monkey</c> is one word and not a key.
        /// </summary>
        private static List<string> Words(string identifier)
        {
            var words = new List<string>();
            var start = 0;

            for (var i = 0; i <= identifier.Length; i++)
            {
                var atEnd = i == identifier.Length;
                var separator = !atEnd && !char.IsLetter(identifier[i]);
                var capital = !atEnd && !separator && i > start && char.IsUpper(identifier[i])
                    && (char.IsLower(identifier[i - 1]) || (i + 1 < identifier.Length && char.IsLower(identifier[i + 1])));

                if (!atEnd && !separator && !capital)
                {
                    continue;
                }

                if (i > start)
                {
                    words.Add(identifier.Substring(start, i - start).ToLowerInvariant());
                }

                start = separator ? i + 1 : i;
            }

            return words;
        }

        /// <summary>The operation that makes a new ordinary byte array for <paramref name="value"/>, or null.</summary>
        private static IOperation OrdinaryArray(IOperation value, IAssemblySymbol own, INamedTypeSymbol collector)
        {
            value = Unwrap(value);

            switch (value)
            {
                case IArrayCreationOperation array when IsByteArray(array.Type):
                    return array;

                case IInvocationOperation call when MakesAnOrdinaryArray(call, own, collector):
                    return call;

                // byte[] key = [.. span]; a collection expression for a span does not make an array on the heap
                case ICollectionExpressionOperation collection when IsByteArray(collection.Type):
                    return collection;

                // data[..16] copies the range into a new array
                case IArrayElementReferenceOperation range when IsByteArray(range.Type) && IsByteArray(range.ArrayReference.Type):
                    return range;

                case IConditionalAccessOperation access:
                    return OrdinaryArray(access.WhenNotNull, own, collector);

                case IAwaitOperation awaited when IsByteArray(awaited.Type) && Awaited(awaited.Operation) is { } task && IsFromOutside(task.TargetMethod, own):
                    return awaited;

                // one ordinary branch is enough: the secret is in it when that branch runs
                case IConditionalOperation conditional:
                    return OrdinaryArray(conditional.WhenTrue, own, collector)
                        ?? (conditional.WhenFalse == null ? null : OrdinaryArray(conditional.WhenFalse, own, collector));

                case ICoalesceOperation coalesce:
                    return OrdinaryArray(coalesce.Value, own, collector) ?? OrdinaryArray(coalesce.WhenNull, own, collector);

                case ISwitchExpressionOperation choice:
                    return choice.Arms.Select(x => OrdinaryArray(x.Value, own, collector)).FirstOrDefault(x => x != null);

                default:
                    return null;
            }
        }

        private static IOperation Unwrap(IOperation value)
        {
            while (true)
            {
                switch (value)
                {
                    case IConversionOperation conversion:
                        value = conversion.Operand;
                        break;
                    case IParenthesizedOperation parenthesized:
                        value = parenthesized.Operand;
                        break;
                    default:
                        return value;
                }
            }
        }

        /// <summary>
        /// A call of a method of the platform or of another library that returns a byte array: no such method gives
        /// an array that never moves, except the allocation of the garbage collector with <c>pinned: true</c>. A
        /// method of this compilation is not reported here: the rule reads its body where it makes its array.
        /// </summary>
        private static bool MakesAnOrdinaryArray(IInvocationOperation call, IAssemblySymbol own, INamedTypeSymbol collector)
        {
            var method = call.TargetMethod;

            if (!IsFromOutside(method, own))
            {
                return false;
            }

            // Array.Clone returns object, so the type of the call says nothing: the type of the array does
            if (method.Name == "Clone" && method.ContainingType?.SpecialType == SpecialType.System_Array)
            {
                return call.Instance != null && IsByteArray(Unwrap(call.Instance).Type);
            }

            if (!IsByteArray(call.Type))
            {
                return false;
            }

            if (collector != null && SymbolEqualityComparer.Default.Equals(method.ContainingType, collector))
            {
                return !call.Arguments.Any(x => x.Parameter?.Name == "pinned" && x.Value.ConstantValue is { HasValue: true, Value: true });
            }

            return true;
        }

        private static bool IsFromOutside(IMethodSymbol method, IAssemblySymbol own)
        {
            // a delegate is a type of the platform, but the method behind it can be one of this compilation
            return !SymbolEqualityComparer.Default.Equals(method.ContainingAssembly, own)
                && method.MethodKind != MethodKind.DelegateInvoke;
        }

        /// <summary>The call that made the awaited task: <c>ConfigureAwait</c> is not that call.</summary>
        private static IInvocationOperation Awaited(IOperation operation)
        {
            var call = Unwrap(operation) as IInvocationOperation;

            while (call is { TargetMethod.Name: "ConfigureAwait", Instance: not null })
            {
                call = Unwrap(call.Instance) as IInvocationOperation;
            }

            return call;
        }

        private static bool IsByteArray(ITypeSymbol type)
        {
            return type is IArrayTypeSymbol { Rank: 1, ElementType.SpecialType: SpecialType.System_Byte };
        }

        private static string Describe(IOperation source)
        {
            switch (source)
            {
                case IArrayCreationOperation:
                    return "new byte[]";
                case ICollectionExpressionOperation:
                    return "a collection expression";
                case IArrayElementReferenceOperation:
                    return "a range of an array";
                case IAwaitOperation awaited:
                    source = Awaited(awaited.Operation);
                    break;
            }

            var call = (IInvocationOperation)source;

            var method = call.TargetMethod;

            return method.ContainingType?.Name == "GC"
                ? "GC." + method.Name + "() without pinned: true"
                : (method.ContainingType == null || method.IsExtensionMethod || method.ReducedFrom != null ? string.Empty : method.ContainingType.Name + ".") + method.Name + "()";
        }
    }
}
