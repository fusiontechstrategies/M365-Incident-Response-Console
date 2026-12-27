# Hybrid identity investigation | AD/Entra preview

> **Preview pending live Entra validation.** Version 6.3.0 includes this Audit-only workflow in **6 → 12**. Use an isolated lab. The example runs in PowerShell 7.6 or later without cloud modules or a Windows domain.

The isolated Windows Server 2022 test matched the same reset attempt and network logon across the domain controller's live Security log, EVTX and XML. The collector ran on that controller. A separate SYSVOL read failed, so the logon alone does not establish file access. Collection from a second computer remains untested.

The offline Entra tests used simulated responses and event exports. Live Graph authentication, tenant permissions, real synchronized SID mapping and live Entra audit coverage still require a separate test tenant. Graph lookup in this workflow reads the identity only. Supply sign-in and directory audit records as separate JSON exports.

## Run the synthetic case

From the repository root in a new PowerShell session, run the following command.

```powershell
pwsh -NoProfile -File ./M365-IR-Console.ps1 -Mode Audit -NoAutoConnect -SkipPreflight -TenantId 11111111-1111-1111-1111-111111111111 -UserPrincipalName case@example.org
```

1. At the main menu enter **6**, then **12**. At the file prompt enter `./examples/hybrid/plan.json` without quotes.
2. Answer **N** for Graph lookup. Leave the computer prompt blank. The example reads only the files in [examples/hybrid](../examples/hybrid).
3. Expect five unique events. Check that the missing source is `NonInteractiveSignIns`. Press Enter to continue and **0** to go back.
4. Choose **10**, then **3** for the HTML report. Press Enter after each action. Choose **5** to seal and **6** to verify. Require `IsValid = True` and `Failed = 0`. Use **0**, then **Q** to exit.

| UTC on 1 February 2026 | Original ID | What the record supports |
| --- | --- | --- |
| 10:05 | 31 | The controller recorded an account lockout. The caller is a shared gateway. |
| 10:10 | step-1 | One self-service step succeeded. |
| 10:20 | reset-1 | A support user completed a reset for the selected target. |
| 10:24 | signin-1 | Entra recorded a successful sign-in. |
| 10:40 | 42 | The destination server recorded a network logon for the synchronized SID. |

Record 41 has the same account name and gateway, but a different SID. It is excluded. The remaining sequence alone cannot identify a person or prove that the reset enabled either sign-in.

## Prepare an authorized case

Use a clean Audit session for one UPN and tenant GUID, an approved encrypted evidence volume, and a dedicated investigator account. Run the normal preflight for real collection. Keep all customer files outside source control. Preserve original exports and hashes separately. Verify the tenant of origin for every export before importing it.

Copy the [example plan](../examples/hybrid/plan.json) to a private local folder. Replace its tenant, target, identity, dates and file names. The plan sets the time window independently of `-Days`. Use ISO 8601 dates with explicit offsets. Start is inclusive and end is exclusive. Use at most 31 days, 12 inputs and 16 MiB per text input. Split larger files or busy host queries into narrower windows. Review the plan and all files before use.

| Source | Preparation | Important limits |
| --- | --- | --- |
| Identity | Verify the [Entra user](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0), tenant, object ID, current UPN, synchronized SID, SAM account name and sync state. Populate the snapshot as shown. Optionally choose Graph identity lookup using delegated `User.Read.All` with approved consent. | Graph reads identity only. If the plan includes a snapshot, the console verifies it against Graph before collecting events. An offline run requires the snapshot. A missing or historic SID limits attribution. |
| `WindowsXml` or `WindowsEvtx` | Obtain authorized Security log exports from domain controllers and destination hosts. XML must contain an Event element or Events with Event children, including named EventData fields. Use separate source files. | EVTX requires Windows. The optional computer prompt queries the Security log of one approved host with the current operator's existing log-read rights. It requires connectivity and appropriate audit policy. Never grant domain admin merely to read logs. |
| `SignIns` and `NonInteractiveSignIns` | Collect separate [Entra sign-in exports](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs) for both sources. Use Graph-shaped JSON with `id`, `createdDateTime`, `userId` or `userPrincipalName`, and `status.errorCode`. | Supply one record, an array, or a Graph page with a value array. Check actual schema before use. JSON Lines, CSV and workspace rows require conversion. Keep original policy and authentication details. |
| `DirectoryAudit` | Export audit events for both actor and target, including IDs, `activityDateTime`, `activityDisplayName`, `initiatedBy`, `targetResources` and `result`. | A [self-service flow step](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-sspr-reporting) alone cannot establish a completed reset. Examine actor-only records separately. |

The import checks explicit tenant fields against the selected GUID. Records without a tenant field rely on the operator-verified source. Reconcile cross-tenant or guest events separately. Use simple file names in the plan directory. The plan cannot request a remote host or a Graph connection. Leave the computer prompt blank for offline imports.

## Resolve identity and evidence conflicts

An account name can be reused. If the snapshot and Graph disagree on tenant, user object ID or synchronized SID, including a SID present on just one side, collection stops. The same comparison protects subsequent collections in the case. Check the user in both directories and preserve the original plan. Use a new case for a different account. A Graph-only plan can omit the identity block entirely when no snapshot is available.

| Finding | What the console does | Investigator action |
| --- | --- | --- |
| Conflicting versions | One event key receives a neutral **Conflicting evidence** summary. Every contributing source shows **Partial**. `ConflictingEvents` counts affected keys once. | Compare `Events[].Variants` in JSON. Each version retains its parsed record and input names. Neither version establishes a final outcome on its own. |
| Unresolved identity | A sign-in missing both user ID and UPN or a directory event with neither an identifiable actor nor target increments `Unresolved`. | Check the original export and field mapping. An identifiable, unrelated account can legitimately produce **No matches**. |
| Incorrect sign-in category | `SignIns` expects boolean true and `NonInteractiveSignIns` expects boolean false. A contradictory or non-boolean value increments `SourceMismatches`. An absent or null flag stays unknown. | Obtain separate exports, verify their schemas and rerun the affected source. The console never moves events between categories automatically. |

Both `Unresolved` and `SourceMismatches` are included in `Rejected`. These rows stay out of the timeline and make source coverage **Partial**. Review the one-based input position and reason under `Coverage[].RejectedRows` in the JSON. Retain the original exports.

## Review evidence and limits

- Examine 4624 and 4625 on the [destination system](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), 4723 and 4724 as attempts, 4740 and 4767 as lockout and unlock, 4771 for Kerberos pre-authentication failures and 4776 for NTLM validation. Check status and substatus. Validate the [reported lockout caller](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740) against gateway or VPN records. Credential validation alone does not establish a destination session.
- Each run writes a separate folder under `Hybrid` in the current protected case. JSON includes identity, collection window, per-source coverage and matching event details. CSV appears only for matching events. The HTML case report shows the latest collection and its first 100 events. Export and disconnect before sealing. Retain originals, retries and a protected manifest copy.
- Inspect missing, unavailable, empty, no-match and partial sources. The default limit is 5,000 input records per source before target filtering. Oversized result sets, rejected rows and unconsumed Graph pages require follow-up. The tool does not follow links. An observed record does not establish full retention or complete audit coverage.
- Deduplication groups source, computer, event ID or record number, and UTC time. Equivalent records share a single version and retain their input names. JSON property order is immaterial. Differences in nested values, array order or serialized XML are preserved for review. CSV includes `VariantCount`. Keep original files for byte-level verification.
- Before production use, validate an approved Windows host, saved EVTX, real export formats, tenant permissions and retention against known records in a test environment. CI uses synthetic files and mocked services.
