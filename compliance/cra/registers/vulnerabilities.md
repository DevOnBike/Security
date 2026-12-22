# Vulnerability register

Task T4 of [CRA-TASK.md](../CRA-TASK.md). One row per report or finding, also
when it is declined. The process is in
[07-vulnerability-handling.md](../07-vulnerability-handling.md).

Rules:

- Add the row on the day the report arrives.
- Until the fix is released, a row holds only the identifier, the dates and
  the state. Details stay in the private GitHub advisory.
- Never delete a row. Correct it and say so in the notes.

| id | Date reported | Source | Affected versions | Severity | Decision | Fix version | Advisory link |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HEIM-2026-001 | 2026-12-20 | Internal review of `master` after the 11.1.0 release (`docs/hardening-plan.md`, stage 1) | 11.1.0 (PDF signing and validation) | Proposal, not approved by the owner: CVSS 4.0 base score 8.7 (High). See "Proposed severity" | Fix. State: fixed in the code of 11.2.0, with tests (pull request #9). Open only: the release, the advisory, and the owner's approval of the proposed score | 11.2.0, not released yet | None yet. Owner's decision of 2026-12-22: a public GitHub security advisory after 11.2.0 is on nuget.org |
| HEIM-2026-002 | 2026-12-20 | The same review (`docs/hardening-plan.md`, stage 2) | Not determined: password hashers and `EmailFpe` in 11.1.0 and earlier. The first affected version was not looked for | Proposal, not approved by the owner: CVSS 4.0 base score 6.9 (Medium). See "Proposed severity" | Fix in 11.2.0. No fix for the 10.x and 0.0.x lines, which are not supported (owner's decision of 2026-12-22). State: fixed in the code of 11.2.0, with tests (pull request #9). Open only: the release, the advisory, and the owner's approval of the proposed score | 11.2.0, not released yet | None yet. Owner's decision of 2026-12-22: a public GitHub security advisory after 11.2.0 is on nuget.org |
| HEIM-2026-003 | 2026-12-22 | Tests added on this branch (`Tests/Pqc/HostileKeyAndSignatureTests.cs`, commits `fc8e800` and `0153e95`) | K-1 and K-4: the versions that contain `HybridEncryptor`, `HybridDecryptor` or `PqcEnvelopedCryptoService`, up to 11.1.0; the first such version is not determined. The seven deferred findings: not determined | Proposal of the main session, not approved by the owner: CVSS 4.0 base score 6.3 (Medium) for K-1 and K-4; "Low", without a score, for the seven deferred findings. See "Proposed severity". Owner's grading of 2026-12-22, as relayed: two findings "from medium upward", seven "minor" | Owner's decision of 2026-12-22: fix the two (K-1, K-4) in this pull request; defer the seven (`docs/hardening-plan.md`). State: K-1 and K-4 are fixed in the code of 11.2.0, with tests (pull request #9). Open: the release, the owner's approval of the proposed score, and the seven deferred findings. Not decided: whether the fixed findings get an advisory | 11.2.0, not released yet, for K-1 and K-4 (commits `886797c` and `d00ce82`; tested; independent review done on 2026-12-22). None for the seven deferred findings | None |

## Notes

- **HEIM-2026-001** groups the findings in the PDF parser, signer and
  validator: missing limits on nesting, counts and decompression; exception
  types other than the documented ones; a validator verdict that did not
  account for all bytes of the document; no policy against weak algorithms or
  unsuitable certificates; network access triggered by a document. The fixes
  and their tests are on this branch (`Sources/Main/PdfSigning/`,
  `Tests/PdfSigning/HostileInputTests.cs`).
- **HEIM-2026-002** groups the findings in the password hashers and
  `EmailFpe`: no bound on lengths and work factors read from a stored record,
  options not validated, a broad `catch` that hid failures, and e-mail
  addresses the cipher could produce but not parse back. The fixes and their
  tests are on this branch (`Sources/Main/Hashing/`,
  `Sources/Main/FormatPreservingEncryption/EmailFpe.cs`,
  `Tests/Hashing/HostileRecordTests.cs`,
  `Tests/FormatPreservingEncryption/EmailFpeTests.cs`).
- **HEIM-2026-003** groups nine behaviours that the tests named in the row
  recorded. It is not established whether one of them is a vulnerability.
  Owner's decision of 2026-12-22 (third message, relayed by the main
  session, not verified): fix everything from medium upward now, in this
  pull request; the minor findings wait and are written down as work to do.
  K-1 and K-4 are fixed in commits `886797c` and `d00ce82`. The fix has
  tests (`Tests/Pqc/HybridKeyBindingTests.cs`,
  `Tests/Pqc/PqcEnvelopeExtensionTests.cs`,
  `Tests/Pqc/HostileKeyAndSignatureTests.cs`), and an independent review by
  a reviewer agent of this project is done; its findings and what happened
  with each are in section 6.24 of the risk assessment. The suite passed
  locally on Windows at commit `d00ce82` (1007 tests on `net10.0`, 1031 on
  `net11.0`); for CI see the checks of pull request #9. Nothing was run on
  Linux or macOS by the reviewer. The fix of K-1 changes the format of
  hybrid ciphertexts
  ([05-user-information.md](../05-user-information.md), item 8(b)). K-2,
  K-3, K-5, K-6, K-7, K-8 and K-9 are deferred and not started
  (`docs/hardening-plan.md`, section "Deferred findings of the key and
  signature tests (2026-12-22)"); their behaviour stays in 11.2.0. The row
  stays open until the deferred findings are closed or accepted. The list is in
  [02-risk-assessment.md](../02-risk-assessment.md), section 6.24. The test
  file, which is on a public branch, describes each behaviour, and section
  6.24 repeats that at the request of the main session. If a later triage finds
  that one of them is a vulnerability, this is again against the rule above;
  it is recorded here as it happened. No private advisory exists for the
  row.
- Rows HEIM-2026-001 and HEIM-2026-002 were found by review, not reported from outside, and no
  exploitation is known. They were described on public branches and in the
  former pull request #8 before a fixed version existed. That is against the
  rule above, which was written afterwards; it is recorded here as it
  happened.
- Correction of 2026-12-22. An earlier note said that the 10.x line is in
  support and that HEIM-2026-002 therefore needs a fix in that line. The
  owner withdrew that on the same day (second round of answers): the 10.x
  line is not supported, and the fixes are not backported
  (`09-support-period.md`, section 1.1). Users of 10.x and 0.0.x move to
  11.2.0 or later, which also targets `net10.0`. Nobody checked how much the
  public API changed between 10.x and 11.x. The 10.x versions on nuget.org
  keep the weaknesses of HEIM-2026-002; the owner will mark them as
  deprecated on nuget.org when 11.2.0 is released (not done yet).
- Version 11.2.0 is not released and no date is set. The go-ahead for the
  merge of pull request #9 was given on 2026-12-22 (owner's instruction, as
  the main session relayed it). Publishing to nuget.org needs its own
  go-ahead of the owner.
- State of HEIM-2026-001 and HEIM-2026-002 on 2026-12-22, in plain words:
  both are fixed in the code of 11.2.0, and the fixes have tests. Neither
  fix is in a released version. What is open for both: the release, the
  advisory, and the owner's approval of the proposed score.
- Owner's decisions of 2026-12-22 on disclosure: HEIM-2026-001 and
  HEIM-2026-002 each get a public
  GitHub security advisory after 11.2.0 is on nuget.org (Annex I, Part II,
  point (4)). Drafts are prepared for the owner, who publishes them. On
  2026-12-22 `gh api repos/DevOnBike/Security/security-advisories` returned
  an empty list, so no advisory exists on GitHub yet. No CVE identifier is
  recorded.
- The proposed severity of the three entries (below) is not approved by the
  owner. The affected versions of HEIM-2026-002 are not determined, and the
  first affected version of HEIM-2026-003 is not determined.
- No report has been received from outside the project (the same query, read
  on 2026-12-22).

## Proposed severity

**Proposal, not approved by the owner.** The owner asked for it on
2026-12-22. The reasoning uses only what this register,
`docs/hardening-plan.md` and `README.md` already say in public; it adds no
detail, and no exploit was written or run for it. The scores were computed
from the vectors below with the Python package `cvss`, version 3.6. The
proposal for HEIM-2026-003 is the main session's, made on 2026-12-22 at the
owner's request; the main session computed the three scores again that day,
and they were computed once more for this file with the same package: 8.7,
6.9 and 6.3.

A library has no fixed deployment, so each score needs an assumed one. The
environment of a real application can raise or lower it. Each entry groups
several findings; the score is for the one finding named, not for the group.

### HEIM-2026-001

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Proposed base score | 8.7 (High) |
| Finding scored | The validator verdict that did not account for all bytes of the document |
| Assumed deployment | A server application that takes PDF documents from untrusted parties, validates them with 11.1.0 with certificate chain validation turned on, and acts on `IsValid` alone |

Reasoning. `docs/hardening-plan.md`, stage 1, says that from 11.2.0 a
signature is invalid when unsigned content follows the last signature. Before
that, content added after a genuine signature did not change the verdict, so
a changed document could pass as signed (VI:H). The attacker needs only a
document that a trusted party signed, and sends the changed file to the
application (AV:N, PR:N).

Assumptions, not derived from the repository:

- AT:N. Holding a genuinely signed document is treated as no special
  condition. With AT:P the score is 8.2.
- UI:N. The server acts on the verdict without a person. If a person must
  open the document, UI:P gives 7.1.
- Chain validation on. With the default options of 11.1.0 the validator
  checked integrity only, so the verdict said nothing about the signer in any
  case; that default is risk P2-3 of `02-risk-assessment.md`, not part of this
  entry.
- An application that also checked `CoversWholeDocument` was not misled. The
  score assumes it did not.

The missing limits on nesting, counts and decompression are the other
candidate for the most severe finding. With default options, and VA:H in
place of VI:H, they give the same score (8.7). Whether a crafted document
stopped the whole process or only one call was not tested for this proposal.

### HEIM-2026-002

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Proposed base score | 6.9 (Medium) |
| Finding scored | No bound on lengths and work factors read from a stored password record |
| Assumed deployment | A server application that verifies passwords against records in its own database, with default options |

Reasoning. `docs/hardening-plan.md`, stage 2, says that the hashers now cap
the salt and hash lengths on verification and that Argon2id takes its bounds
from the configured parameters instead of 1 GiB. Before that, a record with
large parameters made one verification cost far more memory or time than the
application planned for. The attacker must first be able to write or change
a stored record (PR:H), and then starts verifications by logging in (AV:N).

Assumptions, not derived from the repository:

- PR:H. Write access to the record store is treated as a high privilege. An
  application that lets a user supply a whole record would be PR:L (7.1).
- VA:H. Repeated verifications of such a record are assumed to exhaust the
  memory of the service. If the application limits concurrent verifications,
  VA:L gives 5.1.
- Affected versions are not determined, so the score says nothing about
  which versions it applies to.

The other findings of the group (options not validated, the broad `catch`,
e-mail addresses that could not be parsed back) are rated lower here: as the
two documents describe them, they lose or hide single values. They were not
scored one by one.

### HEIM-2026-003

| Item | Value |
| --- | --- |
| Proposed vector | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N` |
| Proposed base score | 6.3 (Medium) |
| Findings scored | The two findings fixed in 11.2.0: K-1 (one message had several valid hybrid ciphertexts) and K-4 (exception types from the ephemeral key of a ciphertext that were not documented) |
| Assumed deployment | A server application that decrypts hybrid ciphertexts from untrusted parties with 11.1.0 or earlier |

Reasoning, as the main session gave it. The attacker sends a ciphertext over
the network, with low complexity (AV:N, AC:L, PR:N, UI:N). An effect needs
an application that relies on one ciphertext for one message (K-1), or one
that handles only `CryptographicException` (K-4); that is the attack
requirement (AT:P). Confidentiality is not affected (VC:N). Integrity is
low (VI:L): a second valid ciphertext exists for the same plaintext, and
the plaintext does not change. Availability is low (VA:L): one request
fails.

The seven deferred findings (K-2, K-3, K-5, K-6, K-7, K-8, K-9) are rated
"Low" by the main session, without a vector or a score: each needs a mistake
of the calling code, or gives only another exception type. They were not
scored one by one.

Not established: whether any of the nine behaviours is a vulnerability
(see the note on HEIM-2026-003 above). The score is a proposal for the case
that the owner treats K-1 and K-4 as one.
