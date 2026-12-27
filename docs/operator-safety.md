# v6.3 operator guide

## AD/Entra preview

**Live Entra validation is pending.** Evaluate **6 → 12** in Audit mode using the [offline walkthrough](hybrid.md). Decline Graph lookup and leave the computer name blank to keep the run offline. For a separate authorized lab, confirm the selected tenant, object ID and synchronized SID independently. Review source coverage and conflicting records before interpreting the timeline.

## Comparing sign-in evidence

In Audit mode, use **2 → 2** to verify the connected tenant and investigator. Then use **6 → 11** to export identity data. Check the collection errors and the time range before interpreting an empty result. **6 → 5** displays sign-ins without exporting the identity investigation.

Version 6.2 appends `UserId`, `AppId`, `ResourceId`, `IsInteractive`, `StatusAdditionalDetails` and `UserAgent` to the sign-in CSV. Use `SignInId` to find the original event and compare the tenant, timestamp and identifiers. A missing interaction flag stays blank. The console preserves a user agent only when the response supplies it. The [Graph v1.0 sign-in resource](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0) does not guarantee that field.

For a full investigation, check interactive and non-interactive records separately in Entra. Review authentication steps and applied policies on the original event. An absent value cannot establish that a client, prompt or policy was absent.

## Before a live change

Use a dedicated PowerShell process and one authorized investigator account. Prefer a tenant GUID. In online preflight, review the operator, tenant and Graph scopes for every connected write service. Exchange and Purview roles still require a separate check. Read-only Teams and SharePoint connections can show as unresolved.

The console compares Graph, Exchange and Purview before and after exact confirmation. A mismatch, unresolved write-service identity or delegated organization stops the change. Disconnect stale sessions and reconnect with the correct identity. A case stays bound to the tenant of its first approved live change. An operator with different account names across services should use separate sessions and verify the correct organization.

## Gaps and retries

The HTML report and full collection's CollectionWindows JSON show each trace or unified audit query separately. Empty means a successful query returned no records. Partial indicates a ceiling, stalled pagination, retention clipping or a failed later query. Unavailable indicates a failed initial service query. Authentication and other setup failures still appear at the collection-step level.

The first and last observed timestamps describe the returned rows. The checkpoint records the last successful request. Neither proves every event was available. User-specific OAuth results exclude tenant-wide consent.

Use **Message and audit investigation → 6** for a read-only retry in the same case and process. For dense periods, select smaller UTC intervals using the function interface. Inspect the original window first.

```powershell
$script:IR.Windows | Format-Table Id, Collector, Target, Status, StartUtc, EndUtc
$gap = $script:IR.Recovery[$windowId]
$middle = $gap.From.AddTicks([long](($gap.To - $gap.From).Ticks / 2))
Resume-IRCollection -Id $windowId -EndDateUtc $middle -Confirm
Resume-IRCollection -Id $windowId -StartDateUtc $middle -Confirm
```

Retries require a resolved matching tenant and retain the initial target and query filters. They issue fresh reads, save nonempty results as separate JSON and preserve the original status. Reconcile overlaps by stable record IDs. Review both new windows and reseal the case. A retry cannot restore expired data. There is no cross-process cursor or automatic merge.

## Optional two-person account status changes

The function interface supports one **Block** or **Unblock** operation per approval. This is a local control for sessions launched with a policy. It does not cover other workflows, impose an Entra role requirement, or stop an administrator from using another client. Protect the launcher, policy, case storage and operator devices. Use service-side controls to enforce separation outside this process.

An administrator must supply a trusted, read-only JSON policy to both operators. Each public key is the canonical Base64 encoding of an RSA SubjectPublicKeyInfo structure, at least 2048 bits. Assign a different identity and independently held signing key to each role. Use responder keys dedicated to this workflow. Never use the publisher's code-signing certificate for incident approvals.

```json
{
  "TenantId": "11111111-1111-1111-1111-111111111111",
  "Requester": {"Account": "requester@example.com", "PublicKey": "<requester SPKI Base64>"},
  "Approver": {"Account": "approver@example.com", "PublicKey": "<approver SPKI Base64>"}
}
```

1. Start a clean process for each responder. Dot-source the console with `-SignInPolicyPath`, `-TenantId`, `-NoAutoConnect` and `-SkipPreflight`. The policy is loaded at startup. Supply RSA signing objects from your approved key provider. Keep all key material on the respective owner's device.
2. The requester initializes a case, completes collection, verifies the operator and target, explicitly selects Live mode and seals the manifest. Keep exchange files outside the case. A journal change after sealing invalidates the request.
3. Create a request in the requester process. Keep the original case open.

```powershell
$null = New-IREvidenceManifest -Confirm:$false
$request = New-IRSignInRequest -Action Block -UserPrincipalName $target -RequesterKey $requesterKey -Minutes 10
$request | ConvertTo-Json | Set-Content -LiteralPath $requestFile
```

4. Transfer the request over an authenticated channel. The approver verifies the policy, target object, tenant, action, case, expiry and evidence digest against independent evidence. The approver can refuse by declining the exact phrase. The approver's private key signs the exact request and its requester signature.

```powershell
$request = Get-Content -LiteralPath $requestFile -Raw | ConvertFrom-Json
$approval = Approve-IRSignInRequest -Request $request -ApproverKey $approverKey
$approval | ConvertTo-Json | Set-Content -LiteralPath $approvalFile
```

5. Return only the approval. The requester reviews the target again, submits the approved operation and completes the ordinary Live confirmation.

```powershell
$approval = Get-Content -LiteralPath $approvalFile -Raw | ConvertFrom-Json
Set-IRUserSignIn -Action Block -UserPrincipalName $target -Approval $approval
```

The console rechecks the account object, status, signatures, case and evidence immediately before recording approval. The plan expires within 30 minutes. A single-use receipt created in the original case prevents a second attempt there. Failure after claiming the receipt also consumes it. Reconcile the actual account state before issuing a new request. Seal a new manifest after completing the action. Preserve the original case and receipts on write-protected archival storage. A copied or rolled-back case is outside the local replay protection boundary.

Test in an approved lab tenant before operational use. The automated tests use synthetic identities, temporary keys and mocked service calls.
