---
name: mutate
description: Break the behaviour a test claims to protect and prove that the test notices, with the guards that stop a mutation from lying — a clean starting point, an edit that matches exactly once, a green baseline, "did not compile" kept apart from "not caught", and a byte-for-byte restore. Use after writing any test whose failure matters (known-answer, tamper, bound, hostile-input), and whenever someone says a change is "pinned by a test".
---

# One mutation, done properly

A test is evidence only if it can fail. This procedure checks that by changing one thing in the product code
and watching the test go red.

## Guards (each one exists because skipping it once produced a false result)

1. **Start clean.** `git status --short` for the file you will mutate must be empty, or you must have a
   backup copy outside the repository. Otherwise you cannot restore it.
2. **Baseline green.** Run the target test first and see it pass. A test that is already red proves nothing
   when it stays red.
3. **The edit matches exactly once.** Replace an exact string and check the count is 1. Zero matches means
   nothing was mutated and the test "survives" for the wrong reason.
4. **Compile failure is not a catch.** If the build fails, the mutation was invalid. Pick another one.
5. **Restore and verify.** Put the file back and confirm `git diff --stat` shows what it showed before you
   started. Then run the test again and see it green.

## Procedure

```bash
# 1. baseline
dotnet test Tests/Tests.csproj -f net10.0 --nologo --filter "FullyQualifiedName~<TestClass>"

# 2. back up, mutate one thing (exact replacement, count must be 1)

# 3. run the same filter; expect the target test to FAIL
dotnet test Tests/Tests.csproj -f net10.0 --nologo --filter "FullyQualifiedName~<TestClass>"

# 4. restore from the backup, check git diff, run again and expect green
```

Use one target framework while mutating; the full gate on both frameworks comes afterwards.

## Mutations worth making in this library

| Target | Mutation | The test that must go red |
| --- | --- | --- |
| A primitive | Change one constant, one rotation, one round count; drop a step | The known-answer test |
| One implementation of a pair | Change the order of nonce, tag and ciphertext | `Implementations_Compare_ShouldWork` |
| Tag or hash comparison | Compare a prefix only; return `true` | The tamper test |
| A bound on verify | Remove the upper or the lower check | The test with a genuine record just outside the bound |
| A length or nesting limit | Remove it or multiply it by 1000 | The hostile-input test for that case |
| A narrow `catch` | Widen it to `catch (Exception)` | The test that expects a real failure to propagate |
| A validator verdict | Skip one condition (coverage of the whole file, padding after the DER, key usage) | The test that builds exactly that document |
| Options validation | Remove one check | The test that constructs the invalid configuration |

## Reading the result

- **Red for the right reason**: the assertion that failed is the one about the mutated behaviour. Good.
- **Red for another reason** (a different test, an unrelated exception): the target test still did not
  notice. Treat as not caught.
- **Green**: the behaviour is unprotected. Write the missing test, then repeat the mutation.
- **Process crash** (stack overflow in the test host): counts as caught for a nesting limit; say so.

## Report

A table: mutation (file, the one-line change), test expected to fail, result (caught / not caught / invalid),
and for "not caught" the test that is missing. Confirm that the working tree is back to its starting state.
