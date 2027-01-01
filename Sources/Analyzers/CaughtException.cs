using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>What a catch block does with the exception that it caught. Used by HMD004.</summary>
    internal static class CaughtException
    {
        /// <summary>
        /// The block gives the whole exception to a call, to a new exception or to a variable. A read of one member
        /// (<c>exception.Message</c>, <c>exception?.Message</c>) and a check of the type do not count, because the
        /// stack trace and the inner exceptions are gone after them.
        /// </summary>
        public static bool IsHandedOn(ICatchClauseOperation clause)
        {
            return clause.ExceptionDeclarationOrExpression is IVariableDeclaratorOperation declarator
                && clause.Handler.Descendants()
                    .OfType<ILocalReferenceOperation>()
                    .Any(x => SymbolEqualityComparer.Default.Equals(x.Local, declarator.Symbol) && IsWhole(x));
        }

        private static bool IsWhole(IOperation reference)
        {
            var child = reference;
            var parent = reference.Parent;

            while (parent is IConversionOperation)
            {
                child = parent;
                parent = parent.Parent;
            }

            return parent switch
            {
                IIsPatternOperation or IIsTypeOperation => false,
                IMemberReferenceOperation => false,
                // exception?.Message reads one member; only exception?.ToString() keeps the whole text
                IConditionalAccessOperation access when ReferenceEquals(access.Operation, child) => IsToStringOfReceiver(access.WhenNotNull),
                // exception.ToString() has the stack trace and the inner exceptions
                IInvocationOperation invocation => invocation.TargetMethod.Name == "ToString",
                _ => true
            };
        }

        private static bool IsToStringOfReceiver(IOperation whenNotNull)
        {
            return whenNotNull.DescendantsAndSelf()
                .OfType<IInvocationOperation>()
                .Any(x => x.Instance is IConditionalAccessInstanceOperation && x.TargetMethod.Name == "ToString");
        }
    }
}
