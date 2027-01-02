using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>The ways in which an assignment takes a value out of the scope of its <c>using</c>, for HMD010 and HMD020.</summary>
    internal static class LeavingValues
    {
        /// <summary>
        /// The target of the assignment is still there when the method ends. For a local this is true too: whether it
        /// outlives the value depends on the value (<see cref="IsDeclaredOutsideTheScopeOf"/>).
        /// </summary>
        public static bool CanOutlive(IOperation target, IAssemblySymbol own)
        {
            return target switch
            {
                // an object that is a local of this method ends with the method unless other code stores it; the rules
                // do not follow it
                IMemberReferenceOperation { Instance: ILocalReferenceOperation } => false,
                IMemberReferenceOperation { Instance: IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ImplicitReceiver } } member
                    when IsMadeForALocal(member) => false,
                IFieldReferenceOperation => true,
                // an indexer stores what it gets; another property of another library can copy
                IPropertyReferenceOperation property => property.Property.IsIndexer
                    || SymbolEqualityComparer.Default.Equals(property.Property.ContainingAssembly, own),
                IParameterReferenceOperation parameter => parameter.Parameter.RefKind is RefKind.Ref or RefKind.Out,
                IArrayElementReferenceOperation element => Operations.Unwrap(element.ArrayReference) is IMemberReferenceOperation,
                ILocalReferenceOperation => true,
                _ => false
            };
        }

        /// <summary>
        /// The target is declared outside the scope of the <c>using</c> that holds <paramref name="held"/>, so it
        /// is still there when the <c>using</c> ends: the statement of <c>using (var x = ...) { }</c>, or the block
        /// around <c>using var x = ...;</c>.
        /// </summary>
        public static bool IsDeclaredOutsideTheScopeOf(ILocalSymbol target, ILocalSymbol held)
        {
            var made = held.DeclaringSyntaxReferences.FirstOrDefault()?.GetSyntax();
            var declared = target.DeclaringSyntaxReferences.FirstOrDefault()?.GetSyntax();

            if (made == null || declared == null)
            {
                return false;
            }

            SyntaxNode scope = made.FirstAncestorOrSelf<UsingStatementSyntax>(x => x.Declaration != null && x.Declaration.Span.Contains(made.Span));

            scope ??= made.FirstAncestorOrSelf<LocalDeclarationStatementSyntax>()?.Parent;

            return scope != null && !scope.Span.Contains(declared.Span);
        }

        /// <summary>The name of the target for a message.</summary>
        public static string Name(IOperation target)
        {
            return target switch
            {
                IArrayElementReferenceOperation element when Operations.Unwrap(element.ArrayReference) is IMemberReferenceOperation array => array.Member.Name,
                IPropertyReferenceOperation { Property.IsIndexer: true, Instance: not null } indexer when Operations.Unwrap(indexer.Instance) is IMemberReferenceOperation owner => owner.Member.Name,
                IMemberReferenceOperation member => member.Member.Name,
                IParameterReferenceOperation parameter => parameter.Parameter.Name,
                ILocalReferenceOperation local => local.Local.Name,
                _ => "the target"
            };
        }

        /// <summary><c>var holder = new Holder { Key = key };</c>: the object that the initializer fills goes into a local.</summary>
        private static bool IsMadeForALocal(IOperation member)
        {
            for (var parent = member.Parent; parent != null; parent = parent.Parent)
            {
                if (parent is IObjectCreationOperation made)
                {
                    IOperation value = made;

                    while (value.Parent is IConversionOperation or IParenthesizedOperation)
                    {
                        value = value.Parent;
                    }

                    return value.Parent is IVariableInitializerOperation { Parent: IVariableDeclaratorOperation };
                }
            }

            return false;
        }
    }
}
