using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>
    /// Finds the operation that makes a new ordinary <c>byte[]</c>: an array that the garbage collector can move.
    /// HMD006 asks this for a value that is a secret by its name, and HMD009 for a value that is a secret by the
    /// place it goes to.
    ///
    /// <para>Every array from outside the compilation is taken as an ordinary one, except that of
    /// <c>GC.AllocateArray</c> and <c>GC.AllocateUninitializedArray</c> with <c>pinned: true</c>. A call of a method
    /// of this compilation is not reported: a rule reads the body of that method, where it makes its array.</para>
    /// </summary>
    internal static class OrdinaryByteArray
    {
        /// <summary>The operation that makes a new ordinary byte array for <paramref name="value"/>, or null.</summary>
        public static IOperation Find(IOperation value, IAssemblySymbol own, INamedTypeSymbol collector)
        {
            value = Operations.Unwrap(value);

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
                    return Find(access.WhenNotNull, own, collector);

                case IAwaitOperation awaited when IsByteArray(awaited.Type) && Awaited(awaited.Operation) is { } task && IsFromOutside(task.TargetMethod, own):
                    return awaited;

                // one ordinary branch is enough: the secret is in it when that branch runs
                case IConditionalOperation conditional:
                    return Find(conditional.WhenTrue, own, collector)
                        ?? (conditional.WhenFalse == null ? null : Find(conditional.WhenFalse, own, collector));

                case ICoalesceOperation coalesce:
                    return Find(coalesce.Value, own, collector) ?? Find(coalesce.WhenNull, own, collector);

                case ISwitchExpressionOperation choice:
                    return choice.Arms.Select(x => Find(x.Value, own, collector)).FirstOrDefault(x => x != null);

                default:
                    return null;
            }
        }

        public static bool IsByteArray(ITypeSymbol type)
        {
            return type is IArrayTypeSymbol { Rank: 1, ElementType.SpecialType: SpecialType.System_Byte };
        }

        /// <summary>The words for the operation that <see cref="Find"/> returned, for the message of a rule.</summary>
        public static string Describe(IOperation source)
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

        /// <summary>
        /// A call of a method of the platform or of another library that returns a byte array: no such method gives
        /// an array that never moves, except the allocation of the garbage collector with <c>pinned: true</c>. A
        /// method of this compilation is not reported here: the rule reads the body of that method, where it makes its array.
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
                return call.Instance != null && IsByteArray(Operations.Unwrap(call.Instance).Type);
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
            var call = Operations.Unwrap(operation) as IInvocationOperation;

            while (call is { TargetMethod.Name: "ConfigureAwait", Instance: not null })
            {
                call = Operations.Unwrap(call.Instance) as IInvocationOperation;
            }

            return call;
        }
    }
}
