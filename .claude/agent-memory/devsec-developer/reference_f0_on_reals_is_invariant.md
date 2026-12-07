---
name: f0-on-reals-is-invariant
description: ":F0 on a real looks culture-invariant and is NOT — +Infinity renders ∞ and NaN renders epäluku/ليس رقم. A culture-invariance probe must include NaN and ±Infinity, and fi-FI and ar-SA."
metadata:
  type: reference
---

**I claimed `double:F0` was a false positive for `DEVSEC047` and I was wrong. The claim is kept here with
its refutation because the way it failed is the reusable part.**

Measured 2026-08-17, .NET 10 / ICU, ordinal comparison, throwaway console under `Tests/bin/` (deleted).
Identical for `F0`, `f0`, `F00`, `F0000`:

| value | invariant | pl-PL | ar-SA | sv-SE | fi-FI | tr-TR | all identical |
|---|---|---|---|---|---|---|---|
| `1234.5` | `1234` | `1234` | `1234` | `1234` | `1234` | `1234` | **yes** |
| `-1234.5` | `-1235` | `-1235` | `؜-1235` | `−1235` | `−1235` | `-1235` | no |
| `+Infinity` | `Infinity` | `∞` | `∞` | `∞` | `∞` | `∞` | **no** |
| `NaN` | `NaN` | `NaN` | `ليس رقم` | `NaN` | `epäluku` | `NaN` | **no** |

`F0` is separator-free, so for a *finite* value the only residual is the negative sign. But a real is not
only finite: `NumberFormatInfo` carries `PositiveInfinitySymbol` and `NaNSymbol` and both move, for values
that are **neither positive nor negative**. `1/0` and `0/0` are exactly what a rate-over-a-counter produces,
which is what these strings carry.

**Two dimensions a culture-invariance probe must cover, and I got one of them:**

1. **Values** — a negative, a zero and a large one is NOT enough. Add `NaN` and `±Infinity` for any real.
2. **Cultures** — invariant versus `pl-PL` alone gives the WRONG verdict here: `pl-PL` uses `U+002D` for the
   negative sign and `NaN` for `NaNSymbol`, so `F0` comes back identical in every arm. **`fi-FI` and `ar-SA`
   are the ones that separate them.**

**The verdict rule that settles which of the two a hit is:** a hit is a **rule defect** only if the
(type, specifier) pair is invariant for **every value the type can represent**. Invariance for the values
one site happens to produce is a **pragma** naming that guarantee — and "non-negative" is not the guarantee,
"finite and non-negative" is.

Related: [[culture-sensitive-diagnostics]].
