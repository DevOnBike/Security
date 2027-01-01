using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// HMD003 - an interpolated string that formats a value with the AMBIENT culture, so the same code
    /// gives different text on a machine with another culture (<c>12.50</c> or <c>12,50</c>).
    ///
    /// <para>Almost all text that this library writes is read by a MACHINE or must be stable: the numbers
    /// of a PDF object, a stored password record, the input of a hash or a signature. On a machine with
    /// the Polish culture a bare <c>$"{width}"</c> writes a decimal comma, and a PDF reader then refuses
    /// the object. The correction is <c>string.Create(CultureInfo.InvariantCulture, $"...")</c> or an
    /// invariant <c>ToString</c>. "Nobody chose the culture" is what the rule reports.</para>
    ///
    /// <para><b>CA1305 is not this rule.</b> CA1305 fires on the choice of an <c>IFormatProvider</c>
    /// overload, and a bare <c>$"{v:P0}"</c> chooses no overload. CA1305 sees <c>d.ToString("F2")</c>,
    /// which this rule does not (the hole has the type <c>string</c>); this rule sees the bare hole.</para>
    ///
    /// <para><b>Which holes fire:</b></para>
    /// <list type="bullet">
    /// <item><c>float</c>, <c>double</c>, <c>decimal</c>, <c>Half</c>, <c>BigInteger</c>: with every format
    /// and with none.</item>
    /// <item><c>DateTime</c>, <c>DateTimeOffset</c>, <c>DateOnly</c>, <c>TimeOnly</c>: unless the format is
    /// one of the round-trip specifiers <c>o O s u R r</c>, which the runtime formats with the invariant
    /// culture whatever the provider.</item>
    /// <item><c>TimeSpan</c>: only with <c>g</c> and <c>G</c>; no format, <c>c</c>, <c>t</c> and <c>T</c>
    /// are the invariant constant format.</item>
    /// <item>An integer or a <c>char</c>: only with a culture-sensitive format (<c>c e f g n p r</c>, or a
    /// custom format with <c>.</c> <c>,</c> <c>%</c> or per mille). <c>d</c> and <c>x</c> are the same in
    /// every culture.</item>
    /// </list>
    ///
    /// <para><b>Exemptions:</b> the caller chose a provider or handed the text to something that will.
    /// That is (1) a conversion to <c>FormattableString</c> or <c>IFormattable</c>, and (2) an
    /// interpolated-string HANDLER argument of a call that also takes an <c>IFormatProvider</c>:
    /// <c>string.Create(provider, $"...")</c>, <c>builder.Append(provider, $"...")</c>.
    /// <c>string.Format(provider, $"...")</c> is NOT exempt: there the text is rendered with the ambient
    /// culture before the provider is used. A provider that is <c>CurrentCulture</c> is exempt too:
    /// somebody chose.</para>
    ///
    /// <para><b>Not caught:</b> a negative integer with no format (some cultures use another minus sign);
    /// a value rendered before the hole with <c>ToString("F2")</c>; a hole of an unconstrained generic
    /// type. An enum hole never fires: the formats of an enum (<c>G F D X</c>) give the name or the number
    /// and do not read the culture. The text of an exception message is not exempt.</para>
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class CultureSensitiveInterpolationAnalyzer : DiagnosticAnalyzer
    {
        public const string DiagnosticId = "HMD003";

        private static readonly DiagnosticDescriptor Rule = new(
            DiagnosticId,
            title: "culture-sensitive interpolation",
            messageFormat:
                "Interpolated string formats {0} value(s) with the ambient culture (first: {1}) - the text "
                + "differs between machines with different cultures; choose the culture: "
                + "string.Create(CultureInfo.InvariantCulture, $\"...\") for text that a machine reads",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Warning,
            isEnabledByDefault: true,
            description:
                "Fires on a float/double/decimal/Half/BigInteger hole whatever the format; on a DateTime, "
                + "DateTimeOffset, DateOnly or TimeOnly hole unless the format is one of the round-trip "
                + "specifiers (o O s u R r); on a TimeSpan hole only for 'g' and 'G'; and on an integral "
                + "hole only when the format is culture-sensitive (c e f g n p r, or a custom format "
                + "with '.', ',', '%' or per mille). Exempt: a conversion to FormattableString or "
                + "IFormattable, and a handler argument of a call that takes an IFormatProvider.");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

        /// <summary>Custom-format characters that move with the culture; the last is per mille.</summary>
        private static readonly char[] CultureSensitiveCustomChars = ['.', ',', '%', '\u2030'];

        /// <summary>
        /// Standard numeric specifiers whose output moves with the culture. 'd', 'x' and 'b' are absent on
        /// purpose: they give the same text in every culture.
        /// </summary>
        private const string CultureSensitiveStandardChars = "CcEeFfGgNnPpRr";

        /// <summary>
        /// The round-trip date specifiers, which the runtime formats with the invariant culture whatever
        /// the provider. 'R' is here AND in the numeric set above: round-trip means invariant for a date
        /// and means the decimal separator of the culture for a double. So the decision depends on the
        /// type of the hole, not on the character.
        /// </summary>
        private const string InvariantDateSpecifiers = "oOsuRr";

        /// <summary>The only two <c>TimeSpan</c> specifiers that move with the culture.</summary>
        private const string CultureSensitiveTimeSpanSpecifiers = "gG";

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(OnCompilationStart);
        }

        /// <summary>
        /// The types that have no <see cref="SpecialType"/> are resolved once per compilation. A null
        /// result means that the type is not in this compilation, and the rule cannot fire for it there.
        /// </summary>
        private static void OnCompilationStart(CompilationStartAnalysisContext context)
        {
            var known = new KnownTypes(context.Compilation);

            context.RegisterOperationAction(
                operationContext => Analyze(operationContext, known),
                OperationKind.InterpolatedString);
        }

        private static void Analyze(OperationAnalysisContext context, KnownTypes known)
        {
            var interpolated = (IInterpolatedStringOperation)context.Operation;

            // One diagnostic per interpolated-string EXPRESSION, not per hole and not per concatenated
            // segment: the correction is to wrap the whole expression once.
            var root = Outermost(interpolated);
            var segments = Segments(root);

            if (segments.Count == 0 || !ReferenceEquals(segments[0], interpolated))
            {
                return;
            }

            if (IsExempt(root, known))
            {
                return;
            }

            var count = 0;
            string first = null;

            foreach (var segment in segments)
            {
                foreach (var part in segment.Parts)
                {
                    var hole = HoleType(part);

                    if (!IsCultureSensitiveHole(hole.Type, hole.Format, known))
                    {
                        continue;
                    }

                    count++;
                    first ??= hole.Type.ToDisplayString();
                }
            }

            if (count == 0)
            {
                return;
            }

            context.ReportDiagnostic(Diagnostic.Create(Rule, root.Syntax.GetLocation(), count, first));
        }

        /// <summary>
        /// Walks out of a <c>$"a{x:F1}" + $"b{x:F2}"</c> chain. The compiler has two shapes for it:
        /// <see cref="IInterpolatedStringAdditionOperation"/> when the target is a handler, and a
        /// <see cref="IBinaryOperation"/> of the type string otherwise.
        /// </summary>
        private static IOperation Outermost(IOperation operation)
        {
            var current = operation;

            while (IsSegmentJoin(current.Parent))
            {
                current = current.Parent;
            }

            return current;
        }

        private static bool IsSegmentJoin(IOperation operation)
        {
            if (operation is IInterpolatedStringAdditionOperation)
            {
                return true;
            }

            return operation is IBinaryOperation
            {
                OperatorKind: BinaryOperatorKind.Add,
                Type.SpecialType: SpecialType.System_String
            };
        }

        /// <summary>
        /// Every interpolated-string segment under <paramref name="root"/>, in source order. A loop, not
        /// recursion, so a long concatenation chain cannot use up the stack.
        /// </summary>
        private static List<IInterpolatedStringOperation> Segments(IOperation root)
        {
            var found = new List<IInterpolatedStringOperation>();
            var pending = new Stack<IOperation>();

            pending.Push(root);

            while (pending.Count > 0)
            {
                var current = pending.Pop();

                if (current is IInterpolatedStringOperation segment)
                {
                    found.Add(segment);
                    continue;
                }

                if (current is IInterpolatedStringAdditionOperation addition)
                {
                    pending.Push(addition.Right);
                    pending.Push(addition.Left);
                    continue;
                }

                if (current is IBinaryOperation binary && IsSegmentJoin(binary))
                {
                    pending.Push(binary.RightOperand);
                    pending.Push(binary.LeftOperand);
                }
            }

            return found;
        }

        /// <summary>
        /// The caller chose a provider, or handed the text to something that will. A WRONG provider is
        /// another subject; this rule is about "nobody chose".
        /// </summary>
        private static bool IsExempt(IOperation root, KnownTypes known)
        {
            var parent = root.Parent;

            if (parent is IConversionOperation conversion
                && IsAny(conversion.Type, known.FormattableString, known.Formattable))
            {
                return true;
            }

            // The IFormatProvider exemption needs the text to be converted to a HANDLER. Without that
            // condition `string.Format(CultureInfo.InvariantCulture, $"{d:F2}")` would be exempt, and it
            // must not be: there the text is rendered with the ambient culture BEFORE the provider is used.
            if (parent is IInterpolatedStringHandlerCreationOperation creation)
            {
                return EnclosingCallTakesFormatProvider(creation, known.FormatProvider);
            }

            return false;
        }

        private static bool IsAny(ITypeSymbol type, INamedTypeSymbol first, INamedTypeSymbol second)
        {
            if (type == null)
            {
                return false;
            }

            return SymbolEqualityComparer.Default.Equals(type, first)
                || SymbolEqualityComparer.Default.Equals(type, second);
        }

        private static bool EnclosingCallTakesFormatProvider(IOperation creation, INamedTypeSymbol formatProvider)
        {
            if (formatProvider == null || creation.Parent is not IArgumentOperation argument)
            {
                return false;
            }

            foreach (var parameter in Parameters(argument.Parent))
            {
                if (SymbolEqualityComparer.Default.Equals(parameter.Type, formatProvider))
                {
                    return true;
                }
            }

            return false;
        }

        private static ImmutableArray<IParameterSymbol> Parameters(IOperation call)
        {
            if (call is IInvocationOperation invocation)
            {
                return invocation.TargetMethod.Parameters;
            }

            if (call is IObjectCreationOperation creation && creation.Constructor != null)
            {
                return creation.Constructor.Parameters;
            }

            return ImmutableArray<IParameterSymbol>.Empty;
        }

        /// <summary>
        /// The type and the format of a hole, read from whichever of the two part shapes this is. The
        /// format is the CONSTANT value (<c>F2</c>, not the syntax text <c>:F2</c>), and on the handler
        /// side it is found by the NAME of the parameter, because the overload with an alignment,
        /// <c>AppendFormatted&lt;T&gt;(T, int, string)</c>, moves its position.
        /// </summary>
        private static (ITypeSymbol Type, string Format) HoleType(IInterpolatedStringContentOperation part)
        {
            if (part is IInterpolationOperation interpolation)
            {
                return (Unwrap(interpolation.Expression).Type, Constant(interpolation.FormatString));
            }

            if (part.Kind != OperationKind.InterpolatedStringAppendFormatted
                || part is not IInterpolatedStringAppendOperation append
                || append.AppendCall is not IInvocationOperation call
                || call.Arguments.Length == 0)
            {
                return (null, null);
            }

            string format = null;

            foreach (var argument in call.Arguments)
            {
                if (argument.Parameter?.Name == "format")
                {
                    format = Constant(argument.Value);
                }
            }

            return (Unwrap(call.Arguments[0].Value).Type, format);
        }

        private static string Constant(IOperation operation)
        {
            if (operation == null)
            {
                return null;
            }

            return operation.ConstantValue.HasValue ? operation.ConstantValue.Value as string : null;
        }

        /// <summary>
        /// Removes the conversions that the compiler inserted (the boxing to <c>object</c> of a handler
        /// overload) and keeps a cast that is written in the source: <c>(object)d</c> is a decision of the
        /// author.
        /// </summary>
        private static IOperation Unwrap(IOperation operation)
        {
            var current = operation;

            while (current is IConversionOperation { IsImplicit: true } conversion)
            {
                current = conversion.Operand;
            }

            return current;
        }

        private static bool IsCultureSensitiveHole(ITypeSymbol type, string format, KnownTypes known)
        {
            var effective = UnwrapNullable(type);

            if (effective == null)
            {
                return false;
            }

            if (IsRealNumber(effective, known))
            {
                return true;
            }

            if (IsDateLike(effective, known))
            {
                return !IsSingle(format, InvariantDateSpecifiers);
            }

            if (SymbolEqualityComparer.Default.Equals(effective, known.TimeSpan))
            {
                return IsSingle(format, CultureSensitiveTimeSpanSpecifiers);
            }

            return IsIntegral(effective) && IsCultureSensitiveSpecifier(format);
        }

        /// <summary>
        /// <c>double?</c> has <see cref="SpecialType.None"/>. Without this step every nullable value would
        /// be missed with no sign of it.
        /// </summary>
        private static ITypeSymbol UnwrapNullable(ITypeSymbol type)
        {
            if (type is INamedTypeSymbol { OriginalDefinition.SpecialType: SpecialType.System_Nullable_T } nullable
                && nullable.TypeArguments.Length == 1)
            {
                return nullable.TypeArguments[0];
            }

            return type;
        }

        private static bool IsRealNumber(ITypeSymbol type, KnownTypes known)
        {
            switch (type.SpecialType)
            {
                case SpecialType.System_Single:
                case SpecialType.System_Double:
                case SpecialType.System_Decimal:
                    return true;
            }

            return SymbolEqualityComparer.Default.Equals(type, known.Half)
                || SymbolEqualityComparer.Default.Equals(type, known.BigInteger);
        }

        private static bool IsDateLike(ITypeSymbol type, KnownTypes known)
        {
            return type.SpecialType == SpecialType.System_DateTime
                || SymbolEqualityComparer.Default.Equals(type, known.DateTimeOffset)
                || SymbolEqualityComparer.Default.Equals(type, known.DateOnly)
                || SymbolEqualityComparer.Default.Equals(type, known.TimeOnly);
        }

        /// <summary>A one-character format from <paramref name="set"/>; anything else is not one.</summary>
        private static bool IsSingle(string format, string set)
        {
            return format != null && format.Length == 1 && set.IndexOf(format[0]) >= 0;
        }

        /// <summary>
        /// An enum is not here on purpose: its formats (G, F, D, X) give the name or the number of the
        /// value and do not read the culture.
        /// </summary>
        private static bool IsIntegral(ITypeSymbol type)
        {
            switch (type.SpecialType)
            {
                case SpecialType.System_SByte:
                case SpecialType.System_Byte:
                case SpecialType.System_Int16:
                case SpecialType.System_UInt16:
                case SpecialType.System_Int32:
                case SpecialType.System_UInt32:
                case SpecialType.System_Int64:
                case SpecialType.System_UInt64:
                case SpecialType.System_IntPtr:
                case SpecialType.System_UIntPtr:
                case SpecialType.System_Char:
                    return true;
            }

            return false;
        }

        private static bool IsCultureSensitiveSpecifier(string format)
        {
            if (string.IsNullOrEmpty(format))
            {
                return false;
            }

            if (IsStandardSpecifier(format))
            {
                return CultureSensitiveStandardChars.IndexOf(format[0]) >= 0;
            }

            return format.IndexOfAny(CultureSensitiveCustomChars) >= 0;
        }

        /// <summary>A standard format is one letter and an optional precision; anything else is custom.</summary>
        private static bool IsStandardSpecifier(string format)
        {
            if (!char.IsLetter(format[0]))
            {
                return false;
            }

            for (var i = 1; i < format.Length; i++)
            {
                if (!char.IsDigit(format[i]))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// The types of the base class library that the rule needs, resolved once per compilation. A null
        /// property means that the type is not in the compilation under analysis.
        /// </summary>
        private sealed class KnownTypes
        {
            public KnownTypes(Compilation compilation)
            {
                TimeSpan = compilation.GetTypeByMetadataName("System.TimeSpan");
                DateTimeOffset = compilation.GetTypeByMetadataName("System.DateTimeOffset");
                DateOnly = compilation.GetTypeByMetadataName("System.DateOnly");
                TimeOnly = compilation.GetTypeByMetadataName("System.TimeOnly");
                Half = compilation.GetTypeByMetadataName("System.Half");
                BigInteger = compilation.GetTypeByMetadataName("System.Numerics.BigInteger");
                FormatProvider = compilation.GetTypeByMetadataName("System.IFormatProvider");
                FormattableString = compilation.GetTypeByMetadataName("System.FormattableString");
                Formattable = compilation.GetTypeByMetadataName("System.IFormattable");
            }

            public INamedTypeSymbol TimeSpan { get; }

            public INamedTypeSymbol DateTimeOffset { get; }

            public INamedTypeSymbol DateOnly { get; }

            public INamedTypeSymbol TimeOnly { get; }

            public INamedTypeSymbol Half { get; }

            public INamedTypeSymbol BigInteger { get; }

            public INamedTypeSymbol FormatProvider { get; }

            public INamedTypeSymbol FormattableString { get; }

            public INamedTypeSymbol Formattable { get; }
        }
    }
}
