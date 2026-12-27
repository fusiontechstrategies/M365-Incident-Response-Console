# Changelog

All notable project changes are documented here.

## 6.3.0 | 2026-12-27

- **AD/Entra preview pending live Entra validation.** Audit menu **6 → 12** brings Windows Security events, interactive and non-interactive sign-ins, and directory audit exports into a UTC timeline for one account.
- Stop collection when verified identifiers disagree. Keep conflicting versions of records for review and flag incomplete or misclassified sources.
- Distinguish a password reset step from a completed reset and separate the initiator from the target. Export the timeline as CSV, retain source details in JSON, and verify the case manifest.
- Include a [synthetic walkthrough](docs/hybrid.md) and mark the preview in the console and HTML report. Native AD DS testing used one isolated Windows Server 2022 domain controller. Entra responses were simulated.

## 6.2.0 | 2026-12-27

- Append user, application and resource IDs, interaction status, status details and any returned user agent to the sign-in CSV. Preserve missing values without inferring a client or changing permissions.
- Use the default PowerShell 7 CSV format to avoid the obsolete NoTypeInformation warning on newer runtimes.
- Refresh packaging and test tools, and cover missing fields, CSV escaping and read-only sign-in permissions in offline tests.

## 6.1.0 | 2026-12-16

- Check connected Graph, Exchange and Purview tenant and operator identities before and after Live confirmation.
- Add opt-in two-person signed approvals for account blocking and unblocking, including target-state revalidation and single-use case receipts.
- Report trace and audit query windows, paging ceilings, timestamps and retry counts. Flag truncated windows and support separate read-only retries.
- Verify Graph SDK parameter compatibility in the dependency smoke workflow.
- Distribute a timestamped Fusion Authenticode script and deterministic package on GitHub.

## 6.0.0 | 2026-12-16

- Record and review offline investigator handoffs with a case-bound journal and HTML report.
- Update the dependency baselines to Microsoft Graph 2.42.0, SharePoint Online 16.0.27911.12001 and Microsoft Teams 8.1.0.
- Align delegated Graph permissions for account status, Conditional Access and application investigations. Validate the returned tenant ID and avoid forwarding cached scopes on reconnect.
- Request indirect app role assignments with eventual consistency and limit the removal menu to verified direct assignments.
- Stop using the investigated mailbox as the Exchange authentication hint. Keep the GitHub release separate from the pending Authenticode and Gallery process.

## 5.1.1 | 2026-11-16

### Added

- Added a versioned, digest-verified release download path and a copy/paste
  offline-first quick start
- Added a safe lab evaluation guide plus synthetic Markdown and JSON case-report
  previews
- Added a future PowerShell Gallery publication plan without changing the
  supported one-file executable or publishing a Gallery package
- Added PowerShell Gallery script metadata with a stable package GUID,
  project, license, author, company, tags, release notes, and informational
  external module inventory
- Added deterministic five-entry Gallery package construction, repeat-build
  comparison, discovery, extraction, and exact installed-script verification
  without public credentials
- Added a deterministic five-minute synthetic-fixture walkthrough that runs
  without cloud modules, authentication, or tenant access

### Changed

- Documented the current platform-validation boundaries, tenant permission
  model, and the unsigned status of the v5.1.1 release asset
- Synchronized citation metadata, release documentation, and the verified
  GitHub asset at version 5.1.1
- Synchronized package, application, changelog, and citation identity at 5.1.1
- Preserved optional, platform-dependent, and operator-approved dependency
  installation rather than turning cloud modules into unconditional package
  dependencies
- Updated the verified module baselines to Exchange Online `3.11.1`, Microsoft
  Graph `2.41.2`, Teams `8.0.0`, and SharePoint Online `16.0.27814.12015`
- Added bounded retry and backoff around PowerShell Gallery discovery and
  installation so transient 5xx responses do not create false dependency drift
- Expanded static analysis from the main executable to every production
  PowerShell script in the repository

### Security

- Neutralized spreadsheet formula prefixes in ordinary CSV exports,
  Axiom-oriented exports, and the CSV evidence manifest while preserving
  numeric values
- Replaced `Compress-Archive` with explicit ZIP construction that includes
  hidden evidence files and verifies the complete archive entry list before
  publishing the archive
- Required explicit local repository identity for packaging validation so a
  test cannot fall through to the public PowerShell Gallery
- Kept the first public Gallery publication, API key use, tagging, signing,
  and release publication behind separate maintainer authorization

## 5.1.0 | 2026-08-22

### Fixed

- Canonicalized Exchange folder identities for folder-permission collection and
  classified known non-queryable system folders separately from collection
  failures
- Made Microsoft Graph additional-property lookup compatible with generic and
  read-only dictionaries
- Replaced recursive Graph SDK user serialization with a bounded evidence
  projection
- Hardened Windows evidence ACL application without requiring owner-assignment
  privileges
- Prevented repeated Audit-mode Graph reconnects when the identity platform
  returns broader scopes that were previously consented
- Added device-code authentication support for Graph, Exchange Online, and Teams
  where the installed module supports it

### Changed

- Ordered built-in Exchange authentication and Exchange-backed collection before
  Graph to avoid the verified module baselines' Graph-first MSAL assembly
  collision
- Reported unavailable licensed services and non-applicable workloads as
  environmental coverage conditions rather than product failures
- Expanded the regression suite from 46 to 52 Pester tests, including detailed
  investigator-report coverage

### Validation

- Live-retested Graph authentication-method collection with five returned records
- Live-retested Exchange folder-permission traversal with zero queryable-folder
  errors and nine internal system folders explicitly classified as not queryable
- Revalidated offline self-tests, Pester, parser checks, and static analysis

## 5.0.0 | 2026-08-20

Initial public release.

### Added

- One-file interactive Microsoft 365 incident response console
- Audit and Live execution modes
- Read-only Microsoft Graph scope replacement in Audit mode
- Common mutation gateway with `ShouldProcess` and exact confirmation
- Durable chained JSONL action logging
- Restricted case-directory and evidence-file permissions
- SHA-256 evidence manifests and verification
- Message Trace V2 cursor handling and retention windows
- Unified Audit Log paging and incomplete-result markers
- Identity, mailbox, application, device, Teams, SharePoint, Purview, Defender, and policy workflows
- HTML case report and portable analyst import exports
- Built-in self-tests, Pester regression tests, static analysis, CI, and weekly dependency validation

### Security

- Removed reliance on retired purge commands
- Blocked unreviewed Graph write scopes in Audit mode
- Added durable approval records before tenant mutations
- Added tamper detection for action logs and evidence files
- Added HTTP status-aware throttling and bounded retries
