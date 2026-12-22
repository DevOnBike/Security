# 08 Reporting procedure (Art. 14)

Task T4 of [CRA-TASK.md](CRA-TASK.md). Steps and templates for the
notifications that Art. 14 of Regulation (EU) 2024/2847 asks of a manufacturer.

Roles, recipients and deadlines below are taken from the official text, read
on 2026-12-22 (source: Publications Office of the EU, CELEX 32024R2847). They
are paraphrased; read the article itself before sending a notification.

This file gives no status against the regulation. The procedure has never
been used or rehearsed.

## 1. When this procedure applies

| Question | Answer | Reference |
| --- | --- | --- |
| From when | Art. 14 applies from 11 September 2026, earlier than the rest of the regulation (11 December 2027). That date has passed, so this procedure is already needed if the owner is a manufacturer (see the row "To whom") | Art. 71(2) |
| To which versions | Also to products placed on the market before 11 December 2027 | Art. 69(3) |
| To whom | The manufacturer. Whether the owner of this repository is one is reasoned in [01-scope-and-role.md](01-scope-and-role.md), section 4: the repository shows no commercial supply today, and the decision is the owner's. On 2026-12-22 the owner stated that the publisher is a sole proprietorship (a natural person who does business, not a legal person; this corrects an earlier answer) with no paid offer today, and chose to keep this folder as preparation for the manufacturer role. The open-source software steward role, to which Art. 24(3) applies Art. 14(1) as far as the steward takes part in development, is defined for a legal person and does not fit as things stand. See `01-scope-and-role.md`, section 4.9 | Art. 3(13), Art. 14(1) and (3) |
| Trigger A | An **actively exploited vulnerability** in the product: there is reliable evidence that a malicious actor exploited it in a system without the permission of the system's owner | Art. 3(42), Art. 14(1) |
| Trigger B | A **severe incident having an impact on the security of the product**: it affects, or can affect, the product's ability to protect the availability, authenticity, integrity or confidentiality of sensitive or important data or functions, or it led, or can lead, to malicious code being introduced or run in the product or in a user's systems | Art. 3(44), Art. 14(3) and (5) |

Examples for this product. Trigger A: evidence that forged PDF signatures
accepted by the validator were used against a user. Trigger B: the publishing
account or the release pipeline is compromised and a package that the owner
did not build is on nuget.org.

A vulnerability that is reported but not exploited does not start this
procedure. It is handled by `07-vulnerability-handling.md` and may be reported
voluntarily (section 6).

## 2. Roles

| Role | Task | Who |
| --- | --- | --- |
| Reporting officer | Decides that a trigger is met, records the time, sends every notification | The repository owner. The documents name the role and no person (owner's decision of 2026-12-22) |
| Deputy | The same, when the reporting officer cannot be reached within the first deadline | None (owner, 2026-12-22) |
| Maintainer | Supplies the technical facts, prepares the fix or mitigation | The repository owner |
| Recipient: CSIRT designated as coordinator | Receives the notification | The CSIRT of the Member State of the manufacturer's main establishment, which is where decisions about the product's cybersecurity are mainly taken (Art. 14(7)). The owner stated Poland on 2026-12-22. The name of the Polish CSIRT designated as coordinator was not checked against an official source and is not recorded here |
| Recipient: ENISA | Receives the same notification at the same time | Art. 14(1) and (3) |
| Channel | The single reporting platform set up and run by ENISA, through the electronic end-point of that CSIRT | Art. 14(7), Art. 16(1). TODO(owner): record the address of the end-point and the account to use, and test the login before it is needed |

Art. 14(7) also gives the order for choosing the Member State when a
manufacturer has no main establishment in the Union. Read it if that is the
case.

## 3. Deadlines

All deadlines of the first two stages count from the moment the manufacturer
**becomes aware**. Write that moment down first (step 1).

### 3.1 Actively exploited vulnerability (Art. 14(2))

| Stage | Deadline | Content | Reference |
| --- | --- | --- | --- |
| Early warning | Without undue delay, at the latest **24 hours** after becoming aware | That there is an actively exploited vulnerability; where applicable, the Member States where the product is known to be available | Art. 14(2)(a) |
| Vulnerability notification | Without undue delay, at the latest **72 hours** after becoming aware (unless already provided) | General information about the product, the general nature of the exploit and of the vulnerability, measures taken, measures users can take; where applicable, how sensitive the information is | Art. 14(2)(b) |
| Final report | At the latest **14 days after a corrective or mitigating measure is available** (unless already provided) | Description of the vulnerability with severity and impact; information about the malicious actor, where available; details of the security update or other corrective measure | Art. 14(2)(c) |

### 3.2 Severe incident (Art. 14(4))

| Stage | Deadline | Content | Reference |
| --- | --- | --- | --- |
| Early warning | Without undue delay, at the latest **24 hours** after becoming aware | That there is a severe incident; whether unlawful or malicious acts are suspected; where applicable, the Member States where the product is known to be available | Art. 14(4)(a) |
| Incident notification | Without undue delay, at the latest **72 hours** after becoming aware (unless already provided) | General information about the nature of the incident, an initial assessment, measures taken, measures users can take; where applicable, how sensitive the information is | Art. 14(4)(b) |
| Final report | At the latest **one month after the incident notification** (unless already provided) | Detailed description with severity and impact; the type of threat or the likely root cause; measures applied and ongoing | Art. 14(4)(c) |

### 3.3 Other duties with a time element

| Duty | When | Reference |
| --- | --- | --- |
| Intermediate report with status updates | When the CSIRT asks for one | Art. 14(6) |
| Inform the affected users, and where appropriate all users, of the vulnerability or incident and of measures they can take | After becoming aware; if the manufacturer is late, the CSIRT may inform users itself | Art. 14(8) |

Art. 64(10)(a) has a rule on fines for microenterprises and small enterprises
that miss the 24-hour deadlines. It does not remove the deadlines.
The owner stated on 2026-12-22 that the owner's business is a microenterprise
(Art. 3(19)); this was not verified against its figures. Art. 64(10)(b)
excludes fines for infringements by open-source software stewards; that role
does not fit the publisher as things stand (`01-scope-and-role.md`,
section 4.9).

## 4. Steps

1. **Record the time of becoming aware** (date, time, time zone) and the
   evidence, in the private advisory for this case. The 24-hour and 72-hour
   deadlines run from this moment.
2. **Decide which trigger applies** (section 1). When in doubt, treat it as
   met and say in the notification what is uncertain.
3. **Send the early warning** within 24 hours (template 5.1 or 5.4). Do not
   wait for a full analysis.
4. **Start the technical work** in parallel: `07-vulnerability-handling.md`,
   sections 3 to 5.
5. **Send the notification** within 72 hours (template 5.2 or 5.5). State how
   sensitive the information is. If spreading it further would create risk,
   ask for the dissemination to be delayed and give the reason (Art. 16(2)).
6. **Inform the users** (template 5.7): a GitHub security advisory, the
   release notes, and deprecation of the affected versions on nuget.org with a
   message. Do this as soon as users can do something useful with the
   information; do not wait for the final report.
7. **Release the fix or mitigation** (`07-vulnerability-handling.md`,
   section 5) and write down the date it became available. The 14-day deadline
   of the final report for trigger A runs from that date.
8. **Send the final report** (template 5.3 or 5.6).
9. **Answer requests** of the CSIRT for intermediate reports (Art. 14(6)).
10. **Close the case**: update `registers/vulnerabilities.md`, file the copies
    (section 7), and note what should change in this procedure.

Before the first use, check whether the Commission has adopted acts that fix
the format or the procedure of notifications (Art. 14(10)) or the grounds for
delaying dissemination (Art. 14(9)), and adapt the templates.

## 5. Templates

Fill in the angle brackets. Leave out nothing silently: write "not known yet"
where that is the case.

### 5.1 Early warning: actively exploited vulnerability (Art. 14(2)(a))

```text
Manufacturer: <name, contact>
Product: DevOnBike.Heimdall (NuGet package), versions <affected versions>
Type of notification: early warning, actively exploited vulnerability
Became aware: <date, time, time zone>
What is known: <one or two sentences; no exploit details needed at this stage>
Member States where the product is known to be available: <list, or
  "published on nuget.org, a public registry reachable from every Member State;
  no information on individual users">
Next notification expected by: <time of becoming aware + 72 hours>
```

### 5.2 Vulnerability notification (Art. 14(2)(b))

```text
Reference to the early warning: <identifier>
Product: DevOnBike.Heimdall, versions <affected>, component <class or area>
General nature of the vulnerability: <for example: a signature validator
  accepts a document that was changed after signing>
General nature of the exploit: <what is known about how it was used>
Measures taken: <fix in progress / fixed in version X / versions deprecated>
Measures users can take: <update to X / configuration / workaround>
Sensitivity of this information: <public / limited / do not disseminate, with reason>
Request to delay dissemination (Art. 16(2)): <no / yes, because ...>
```

### 5.3 Final report: vulnerability (Art. 14(2)(c))

```text
Reference: <identifiers of the earlier notifications>
Description of the vulnerability: <technical description>
Severity and impact: <CVSS vector and score; what an attacker gains>
Malicious actor, where available: <information, or "none available">
Corrective measure: fixed in version <X>, released on <date>; advisory <link>;
  CVE <id>
Date the corrective or mitigating measure became available: <date>
```

### 5.4 Early warning: severe incident (Art. 14(4)(a))

```text
Manufacturer: <name, contact>
Product: DevOnBike.Heimdall (NuGet package), versions <affected versions>
Type of notification: early warning, severe incident
Became aware: <date, time, time zone>
What happened: <one or two sentences>
Suspected to be caused by unlawful or malicious acts: <yes / no / not known yet>
Member States where the product is known to be available: <as in 5.1>
```

### 5.5 Incident notification (Art. 14(4)(b))

```text
Reference to the early warning: <identifier>
Nature of the incident: <what was affected: source, build, signing, publishing account, package>
Initial assessment: <scope, affected versions, whether users are at risk>
Measures taken: <for example: credentials revoked, package unlisted, pipeline stopped>
Measures users can take: <for example: do not use version X; check the provenance
  of the package, see compliance/cra/evidence/README.md>
Sensitivity of this information: <public / limited / do not disseminate, with reason>
```

### 5.6 Final report: incident (Art. 14(4)(c))

```text
Reference: <identifiers of the earlier notifications>
Detailed description: <timeline, what was affected>
Severity and impact: <who was affected and how>
Type of threat or likely root cause: <description>
Mitigation measures applied and ongoing: <list>
```

### 5.7 Notice to users (Art. 14(8))

```text
Title: <short, names the product and the problem>
Affected: DevOnBike.Heimdall <version range>
Fixed in: <version, or "no fix yet">
What can happen: <impact in one paragraph, without instructions for an attack>
What you should do now: <update / workaround / check>
Is it being exploited: <yes / under investigation>
More: <advisory link>
```

## 6. Voluntary reporting (Art. 15)

A vulnerability that is not actively exploited, a cyber threat, an incident
that is not severe, or a near miss may be reported to a CSIRT designated as
coordinator or to ENISA on a voluntary basis (Art. 15(1) and (2)). Such a
report alone does not add obligations (Art. 15(5)), and the act of notifying
does not increase liability (Art. 17(4)). TODO(owner): Decide when to use this.

## 7. Records to keep for each case

| Record | Where |
| --- | --- |
| Time of becoming aware and the evidence | The private GitHub advisory of the case |
| A copy of each notification, with the time it was sent and the confirmation of receipt | A private GitHub repository of the owner (owner's decision of 2026-12-22). Its name is not recorded in this public repository |
| The notice to users | The published advisory and the release notes |
| The outcome | `registers/vulnerabilities.md` |

## 8. Known gaps

- One person holds every role and there is no deputy (section 2).
- The Member State is Poland, but the CSIRT, the notification end-point and
  the account are not recorded and the login is not tested (section 2).
- The procedure has not been rehearsed. With one person in every role, a
  24-hour deadline can be missed by absence alone.
- The library has no telemetry and no list of its users, so "becoming aware"
  of exploitation depends on reports from others.
