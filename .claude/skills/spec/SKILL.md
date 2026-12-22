---
name: spec
description: Write a short plan before code for a change that adds a feature, touches several files or changes a public interface or a format in Heimdall — scope, threat model, the interface, compatibility, the tests that will prove it and the gates it must pass. Use when starting a new primitive, a new area (as PDF signing was), a hardening pass, or any change whose scope is not yet clear. The plan goes in docs/ and is agreed with the owner before implementation starts.
---

# Plan first

The repository keeps its plans in `docs/` as `<topic>-plan.md` (see `docs/pdf-signing-plan.md`). A plan is
short, says what will **not** be done, and names the tests before the code exists.

## When a plan is needed

- A new primitive, a new area, or a new public interface.
- A change to an output, wire format or stored record format.
- Work that reads data from outside for the first time (a new parser or validator).
- Anything that will take more than one commit.

A bug fix with an obvious test does not need one.

## Before writing

1. Read `AGENTS.md` and the code the change touches. List what already exists that the change can reuse.
2. Find the standard. Note the document, the section and where its test vectors are.
3. Ask the owner the questions whose answers change the design. One at a time, most important first. Do not
   fill a gap with a guess and write it down as a requirement.

## The plan file

```markdown
# <Topic> plan

## Goal
One paragraph: what a user of the library can do afterwards that they cannot do now.

## Scope
- In: ...
- Out (and why): ...

## Standard and references
RFC / FIPS / NIST SP with sections; where the known-answer vectors come from.

## Public interface
The interface(s) in `Abstractions/`, the option types, what each method throws and returns.
Which side exists: pure .NET, Bouncy Castle, or both. If one is missing, why.

## Formats and compatibility
Wire or record format, byte by byte. What happens to data written by earlier versions.
Is this a patch, a minor or a major version, and why.

## Threat model
Who controls which input. For each input: what a hostile value could do (crash, hang, memory,
forged acceptance, downgrade, outbound request, information leak) and the limit or check that stops it.

## Secrets
Which values are secret, where they live (`SafeByteArray` / `SafeByteSpan`), when they are wiped.

## Tests
- Known-answer tests: which vectors.
- `Implementations_Compare_ShouldWork`.
- Tamper and edge cases.
- Hostile-input cases, by name.
- Compatibility tests with captured outputs, when something existing changes.

## Gates
- `dotnet build Security.sln` without new warnings; `dotnet test Tests/Tests.csproj` green on both frameworks.
- Each important test shown to fail when its check is removed.
- An independent read-only review of the diff for anything that parses outside data.
- External interoperability check where one exists (another implementation reads our output).

## Stages
Numbered, each ending in something that runs and can be committed on its own.

## Open questions
Decisions that belong to the owner, each as a question with the options and a recommendation.
```

## Rules

- State limits as numbers (bytes, iterations, nesting levels), not as adjectives.
- Every "must" in the plan has a test named next to it.
- Do not promise conformance to a standard unless a test or an external check in the plan shows it.
- When the owner decides an open question, record the decision and its date in the plan.
- Keep the plan current while implementing: a stage that changed is edited, not left to rot.

## After the plan is agreed

Implement stage by stage. For a primitive follow `new-primitive`; for parsers follow `fuzz-input`; prove the
tests with `mutate`; run `/check` before each commit.
