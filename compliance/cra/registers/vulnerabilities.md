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
| HEIM-2026-001 | 2026-12-20 | Internal review of `master` after the 11.1.0 release (`docs/hardening-plan.md`, stage 1) | 11.1.0 (PDF signing and validation) | Not scored. TODO(owner) | Fix | 11.2.0, not released yet | None. TODO(owner) |
| HEIM-2026-002 | 2026-12-20 | The same review (`docs/hardening-plan.md`, stage 2) | Not determined: password hashers and `EmailFpe` in 11.1.0 and earlier. TODO(owner) | Not scored. TODO(owner) | Fix | 11.2.0, not released yet | None. TODO(owner) |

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
- Both rows were found by review, not reported from outside, and no
  exploitation is known. They were described on public branches and in the
  former pull request #8 before a fixed version existed. That is against the
  rule above, which was written afterwards; it is recorded here as it
  happened.
- The owner decided on 2026-12-22 that the 10.x line is in support
  (`09-support-period.md`). HEIM-2026-002 therefore needs a fix in that line
  as well; none is written or released, and it needs the owner's go-ahead.
  The 0.0.x line is not supported and gets no fix.
- TODO(owner): After 11.2.0 is released, score both groups, decide whether to
  publish GitHub security advisories for them (Annex I, Part II, point (4)),
  and determine the affected versions of HEIM-2026-002.
- No report has been received from outside the project
  (`gh api repos/DevOnBike/Security/security-advisories` returned an empty list
  on 2026-12-22).
