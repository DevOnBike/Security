using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>Small steps through the operation tree that more than one rule takes.</summary>
    internal static class Operations
    {
        /// <summary>The operation under the conversions and the parentheses around it.</summary>
        public static IOperation Unwrap(IOperation value)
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
        /// The value that a local got in its declaration, or null. This is one step and not a flow analysis: a local
        /// that gets another value later is still read as its first value.
        /// </summary>
        public static IOperation InitializerOf(ILocalSymbol local, IOperation user)
        {
            var model = user.SemanticModel;

            if (model == null)
            {
                return null;
            }

            foreach (var reference in local.DeclaringSyntaxReferences)
            {
                if (reference.SyntaxTree != model.SyntaxTree)
                {
                    continue;
                }

                if (model.GetOperation(reference.GetSyntax()) is IVariableDeclaratorOperation declarator)
                {
                    return declarator.GetVariableInitializer()?.Value;
                }
            }

            return null;
        }

        /// <summary>
        /// The values that <paramref name="value"/> can be: the value itself, or each branch of <c>?:</c>, each arm of a
        /// <c>switch</c> expression, both sides of <c>??</c> and each element of a tuple, under conversions and
        /// parentheses.
        /// </summary>
        public static IEnumerable<IOperation> Choices(IOperation value)
        {
            value = Unwrap(value);

            var parts = value switch
            {
                IConditionalOperation conditional => conditional.WhenFalse == null
                    ? new[] { conditional.WhenTrue }
                    : new[] { conditional.WhenTrue, conditional.WhenFalse },
                ISwitchExpressionOperation choice => choice.Arms.Select(x => x.Value),
                ICoalesceOperation coalesce => new[] { coalesce.Value, coalesce.WhenNull },
                ITupleOperation tuple => tuple.Elements,
                _ => null
            };

            return parts == null ? new[] { value } : parts.SelectMany(Choices);
        }

        /// <summary>The method, local function or lambda that <paramref name="operation"/> runs in.</summary>
        public static ISymbol FunctionOf(IOperation operation, ISymbol containing)
        {
            for (var parent = operation.Parent; parent != null; parent = parent.Parent)
            {
                switch (parent)
                {
                    case ILocalFunctionOperation local:
                        return local.Symbol;
                    case IAnonymousFunctionOperation anonymous:
                        return anonymous.Symbol;
                }
            }

            return containing;
        }

        /// <summary>The outermost operation of the method, local function or lambda that <paramref name="operation"/> runs in.</summary>
        public static IOperation BodyOf(IOperation operation)
        {
            var body = operation;

            for (var parent = operation.Parent; parent != null; parent = parent.Parent)
            {
                if (parent is ILocalFunctionOperation or IAnonymousFunctionOperation)
                {
                    return parent;
                }

                body = parent;
            }

            return body;
        }
    }
}
