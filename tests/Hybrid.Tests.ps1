BeforeAll {
    . (Join-Path $PSScriptRoot '../M365-IR-Console.ps1') -NoAutoConnect -SkipPreflight -OutputRoot $TestDrive
    $script:IR.Interactive = $false
    function script:Get-MgUser { [CmdletBinding()] param([string]$UserId,[string[]]$Property) }
    function script:Get-MgContext { [CmdletBinding()] param() }
    function script:New-HybridFixture {
        $script:IR.Mode = 'Audit'
        $script:IR.CaseTenant = $null
        $script:IR.TenantId = '11111111-1111-1111-1111-111111111111'
        $script:IR.TargetUpn = 'case@example.org'
        $script:user = @{
            tenantId=$script:IR.TenantId; id='22222222-2222-2222-2222-222222222222'
            userPrincipalName=$script:IR.TargetUpn; onPremisesSamAccountName='case'
            onPremisesSyncEnabled=$true; onPremisesSecurityIdentifier='S-1-5-21-1-2-3-1001'
        }
        $script:identity = Resolve-IRHybridIdentity -Snapshot $script:user
    }
}

Describe 'Hybrid identity' {
    BeforeEach { New-HybridFixture }

    It 'requires a unique user in the selected tenant and rejects invalid account SIDs' {
        $script:identity.Binding | Should -Be Synchronized
        foreach ($bad in @(@{tenantId='wrong'},@{id=$null},@{userPrincipalName='other@example.org'},
            @{onPremisesSecurityIdentifier='S-1-5-21-1-2-3-4294967296'},@{onPremisesSecurityIdentifier='bad'})) {
            $copy = $script:user.Clone()
            foreach ($key in $bad.Keys) { $copy[$key] = $bad[$key] }
            { Resolve-IRHybridIdentity -Snapshot $copy } | Should -Throw
        }
        { Resolve-IRHybridIdentity -Snapshot @($script:user,$script:user) } | Should -Throw
    }

    It 'keeps unknown and historical SID distinct and disallows Live mode' {
        $script:user.onPremisesSyncEnabled=$false
        (Resolve-IRHybridIdentity -Snapshot $script:user).Binding | Should -Match Historical
        $script:user.onPremisesSecurityIdentifier=$null
        (Resolve-IRHybridIdentity -Snapshot $script:user).Sid | Should -BeNullOrEmpty
        $script:IR.Mode='Live'
        { Resolve-IRHybridIdentity -Snapshot $script:user } | Should -Throw '*Audit*'
    }

    It 'allows one checked delegated user lookup only with explicit selection' {
        Mock Connect-IRGraph {}
        Mock Get-MgContext { @{TenantId=$script:IR.TenantId} }
        Mock Get-MgUser { $script:user }
        (Resolve-IRHybridIdentity -UseGraph).Source | Should -Be Graph
        Should -Invoke Connect-IRGraph -Times 1 -Exactly -ParameterFilter { $Scopes.Count -eq 1 -and $Scopes[0] -eq 'User.Read.All' }
        Mock Get-MgContext { @{TenantId='wrong'} }
        { Resolve-IRHybridIdentity -UseGraph } | Should -Throw '*tenant*'
        Should -Invoke Get-MgUser -Times 1 -Exactly
    }
}

Describe 'Windows event evidence' {
    BeforeEach {
        New-HybridFixture
        $script:xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><Channel>Security</Channel><EventRecordID>33</EventRecordID><Computer>host1</Computer><TimeCreated SystemTime="2026-02-02T06:00:00-05:00"/></System><EventData><Data Name="TargetUserName">case</Data><Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data><Data Name="SubStatus">0xc0000234</Data><Data Name="LogonType">3</Data><Data Name="WorkstationName">proxy</Data></EventData></Event>'
    }

    It 'extracts named fields, original XML and UTC, separating intermediary and host' {
        $row = ConvertFrom-IRWindowsEvent (Read-IRHybridXml $script:xml) $script:identity
        $row.Utc | Should -Match 'T11:00:00.*Z'
        $row.Match | Should -Be SID
        $row.SubStatus | Should -Be '0xc0000234'
        $row.Caller | Should -Be proxy
        $row.Computer | Should -Be host1
        $row.Raw | Should -Match 'TargetUserSid'
    }

    It 'rejects conflicting identifiers and treats a name alone as provisional' {
        ConvertFrom-IRWindowsEvent (Read-IRHybridXml ($script:xml.Replace('1001','1002'))) $script:identity | Should -BeNullOrEmpty
        $r = ConvertFrom-IRWindowsEvent (Read-IRHybridXml ($script:xml.Replace($script:identity.Sid,'S-1-0-0'))) $script:identity
        $r.Match | Should -Be 'Name candidate'
    }

    It 'does not equate a password reset attempt or NTLM validation with a successful logon' {
        $eventXml = $script:xml.Replace('4625','4724')
        (ConvertFrom-IRWindowsEvent (Read-IRHybridXml $eventXml) $script:identity).Activity | Should -Be 'Password reset attempt'
        $eventXml = $script:xml.Replace('4625','4776').Replace('SubStatus','Status').Replace('0xc0000234','0x0')
        (ConvertFrom-IRWindowsEvent (Read-IRHybridXml $eventXml) $script:identity).Activity | Should -Be 'Credential validation succeeded'
    }

    It 'rejects unsafe XML, ambiguous time and broad queries' {
        { Read-IRHybridXml '<!DOCTYPE a><Events/>' } | Should -Throw
        { ConvertTo-IRHybridUtc '2026-01-02T00:00:00' } | Should -Throw
        { Read-IRSecurityEvent -ComputerName '*' -Start '2026-01-02' -End '2026-01-03' } | Should -Throw
        { Read-IRSecurityEvent -ComputerName 'host' -Start '2026-01-01' -End '2026-03-01' } | Should -Throw '*window*'
        if (!$IsWindows) { { Read-IRSecurityEvent -Path 'saved.evtx' -Start '2026-01-02' -End '2026-01-03' } | Should -Throw '*Windows*' }
    }
}

Describe 'Entra audit and sign-ins' {
    BeforeEach {
        New-HybridFixture
        $script:change = @{
            id='audit1'; activityDateTime='2026-02-02T04:00:00Z'; result='success'
            activityDisplayName='Self-service password reset flow activity progress'
            initiatedBy=@{user=@{id='support-id';userPrincipalName='support@example.org'}}
            targetResources=@(@{id=$script:user.id;userPrincipalName='old@example.org'})
        }
        $script:login = @{
            id='login1'; createdDateTime='2026-02-02T04:10:00Z'; userId=$script:user.id
            userPrincipalName=$script:identity.UPN; status=@{errorCode=0}; isInteractive=$false
            authenticationDetails=@(@{succeeded=$true}); conditionalAccessStatus='notApplied'
        }
    }
    It 'separates flow progress, terminal resets, failed changes and method events' {
        (ConvertFrom-IREntraEvent $script:change $script:identity DirectoryAudit).Activity | Should -Be 'Reset step'
        $script:change.activityDisplayName='Reset password (by admin)'
        $row = ConvertFrom-IREntraEvent $script:change $script:identity DirectoryAudit
        $row.Activity | Should -Be 'Reset completed'
        $row.Actor | Should -Be 'support@example.org'
        $row.Match | Should -Be 'Object ID'
        $script:change.result='failure'
        (ConvertFrom-IREntraEvent $script:change $script:identity DirectoryAudit).Activity | Should -Be 'Reset failed'
        $script:change.activityDisplayName='User registered security info'
        (ConvertFrom-IREntraEvent $script:change $script:identity DirectoryAudit).Activity | Should -Be 'Authentication method activity'
    }
    It 'does not describe the administrator as the reset target' {
        $script:change.activityDisplayName='Reset password (by admin)'
        $script:change.initiatedBy.user.id=$script:identity.UserId
        $script:change.targetResources=@(@{id='different';userPrincipalName=$script:identity.UPN})
        $row = ConvertFrom-IREntraEvent $script:change $script:identity DirectoryAudit
        $row.Role | Should -Be 'Actor only'
        $row.Activity | Should -Not -Be 'Reset completed'
    }
    It 'retains original authentication and CA context and disambiguates sign-ins' {
        $row=ConvertFrom-IREntraEvent $script:login $script:identity NonInteractiveSignIns
        $row.Activity | Should -Be 'Sign-in succeeded'
        $row.Raw.conditionalAccessStatus | Should -Be 'notApplied'
        $row.Raw.authenticationDetails[0].succeeded | Should -BeTrue
        $script:login.isInteractive=$true
        $script:login.userId='different'
        ConvertFrom-IREntraEvent $script:login $script:identity SignIns | Should -BeNullOrEmpty
        $script:login.userId=$null
        $script:login.status=$null
        $row=ConvertFrom-IREntraEvent $script:login $script:identity SignIns
        $row.Match | Should -Be 'UPN candidate'
        $row.Activity | Should -Be 'Sign-in outcome unknown'
        $script:login.tenantId='different'
        { ConvertFrom-IREntraEvent $script:login $script:identity SignIns } | Should -Throw '*tenant*'
    }
}

Describe 'Hybrid timeline, gaps and sealing' {
    BeforeEach {
        New-HybridFixture
        $null=Initialize-IRCase -ForceNew -Confirm:$false
        $script:path=Join-Path $TestDrive 'plan.json'
        $script:plan=@{tenantId=$script:user.tenantId;userPrincipalName=$script:identity.UPN;identity=$script:user
            startUtc='2026-02-01T00:00:00Z'; endUtc='2026-02-02T00:00:00Z'
            sources=@(@{kind='SignIns';file='a.json'},@{kind='SignIns';file='b.json'},
                @{kind='DirectoryAudit';file='empty.json'},@{kind='WindowsXml';file='absent.xml'})}
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        $script:record=@{id='a1';createdDateTime='2026-02-01T02:00:00Z';userId=$script:user.id
            appDisplayName='=example';ipAddress='<unsafe>';status=@{errorCode=0}}
        $script:record | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'a.json')
        '[]' | Set-Content (Join-Path $TestDrive 'empty.json')
    }
    It 'retains each conflicting version without letting input order select a sign-in outcome' {
        $failed=$script:record.Clone()
        $failed.status=@{errorCode=50126}
        foreach ($first in @('success','failure')) {
            $a,$b = if ($first -eq 'success') { $script:record,$failed } else { $failed,$script:record }
            $a | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'a.json')
            ConvertTo-Json -InputObject @($b,$b) | Set-Content (Join-Path $TestDrive 'b.json')
            $result=Export-IRHybridInvestigation $script:path
            $result.UniqueEvents | Should -Be 1
            $result.ConflictingEvents | Should -Be 1
            $result.Coverage[0].Status | Should -Be Partial
            $result.Coverage[1].Status | Should -Be Partial
            $result.Coverage[0].Conflicts | Should -Be 1
            $result.Coverage[1].Duplicates | Should -Be 1
            $item=(Get-Content -LiteralPath $result.Json -Raw | ConvertFrom-Json -DateKind String).Events[0]
            $item.Activity | Should -Be 'Conflicting evidence'
            $item.Variants.Count | Should -Be 2
            ($item.Variants | ForEach-Object { $_.Raw.status.errorCode } | Sort-Object) -join ',' | Should -Be '0,50126'
            ($item.Variants | Where-Object { $_.Raw.status.errorCode -eq $a.status.errorCode }).Inputs | Should -Contain 'a.json'
            $csv=@(Import-Csv -LiteralPath $result.Csv)
            $csv[0].Activity | Should -Be 'Conflicting evidence'
            $csv[0].Status | Should -Be 'Conflict'
            $csv[0].VariantCount | Should -Be '2'
            $html=ConvertTo-IRHybridHtml | Out-String
            $html | Should -Match 'Conflicting evidence'
            $html | Should -Not -Match 'Sign-in succeeded|Sign-in failed'
        }
    }

    It 'compares nested evidence without treating reordered JSON properties as a conflict' {
        $script:record.status=@{errorCode=0;additionalDetails='prior claim'}
        $script:record | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'a.json')
        $copy=[ordered]@{status=[ordered]@{additionalDetails='prior claim';errorCode=0}
            id='a1';appDisplayName='=example';createdDateTime=$script:record.createdDateTime
            ipAddress='<unsafe>';userId=$script:user.id}
        $copy | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'b.json')
        $same=Export-IRHybridInvestigation $script:path
        $same.ConflictingEvents | Should -Be 0
        $same.Coverage[1].Duplicates | Should -Be 1
        $copy.status.additionalDetails='fresh prompt'
        $copy | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'b.json')
        $different=Export-IRHybridInvestigation $script:path
        $different.ConflictingEvents | Should -Be 1
        $different.Coverage[1].Duplicates | Should -Be 0
        $null=New-IREvidenceManifest
        (Test-IREvidenceManifest).IsValid | Should -BeTrue
    }

    It 'rejects a reused UPN if either the Graph object ID or SID conflicts with the supplied snapshot' {
        Mock Connect-IRGraph {}
        Mock Get-MgContext { @{TenantId=$script:IR.TenantId} }
        Mock Get-MgUser { $script:graphIdentity }
        Mock Read-IRHybridSource { throw 'Must not read events' }
        foreach ($key in 'id','onPremisesSecurityIdentifier') {
            $script:graphIdentity=$script:user.Clone()
            $script:graphIdentity[$key]=if ($key -eq 'id') { '55555555-5555-5555-5555-555555555555' } else { 'S-1-5-21-1-2-3-2002' }
            { Export-IRHybridInvestigation $script:path -UseGraph } | Should -Throw '*reconcile*'
            $script:IR.CaseTenant | Should -BeNullOrEmpty
            $script:IR.Results.ContainsKey('Hybrid') | Should -BeFalse
        }
        Should -Invoke Read-IRHybridSource -Times 0
    }

    It 'accepts matching Graph and snapshot identities and rejects changed SID on subsequent collection' {
        Mock Connect-IRGraph {}
        Mock Get-MgContext { @{TenantId=$script:IR.TenantId} }
        Mock Get-MgUser { $script:user }
        $first=Export-IRHybridInvestigation $script:path -UseGraph
        $first.UniqueEvents | Should -Be 1
        $script:IR.Results.Hybrid.Identity.Source | Should -Be Graph
        $script:plan.Remove('identity')
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        (Export-IRHybridInvestigation $script:path -UseGraph).UniqueEvents | Should -Be 1
        $script:user.onPremisesSecurityIdentifier=$null
        { Export-IRHybridInvestigation $script:path -UseGraph } | Should -Throw '*reconcile*'
        $script:IR.Results.Hybrid.Identity.Sid | Should -Be 'S-1-5-21-1-2-3-1001'
    }

    It 'flags unresolvable sign-ins as partial and keeps unrelated valid identities separate' {
        $unknown=$script:record.Clone()
        $unknown.Remove('userId')
        $unknown.userPrincipalName='  '
        $other=$script:record.Clone()
        $other.userId='33333333-3333-3333-3333-333333333333'
        $unknown | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'a.json')
        $other | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'b.json')
        $result=Export-IRHybridInvestigation $script:path
        $result.UniqueEvents | Should -Be 0
        $result.Coverage[0].Status | Should -Be Partial
        $result.Coverage[0].Unresolved | Should -Be 1
        $result.Coverage[0].Rejected | Should -Be 1
        $result.Coverage[0].RejectedRows[0].InputRow | Should -Be 1
        $result.Coverage[0].Note | Should -Match 'userId.*userPrincipalName'
        $result.Coverage[1].Status | Should -Be 'No matches'
        $result.Coverage[1].Unresolved | Should -Be 0
        $result.Csv | Should -BeNullOrEmpty
    }

    It 'flags directory rows without identifiable actors or targets but keeps a valid actor-only event' {
        $audit=@{id='bad';activityDateTime=$script:record.createdDateTime;activityDisplayName='Reset password'
            result='success';targetResources=@(@{displayName='Unknown'})}
        $known=$audit.Clone(); $known.id='actor'; $known.initiatedBy=@{user=@{id=$script:user.id}}
        ConvertTo-Json -InputObject @($audit,$known) -Depth 6 | Set-Content (Join-Path $TestDrive 'empty.json')
        $result=Export-IRHybridInvestigation $script:path
        $result.Coverage[2].Unresolved | Should -Be 1
        $result.Coverage[2].Matching | Should -Be 1
        $result.Coverage[2].Status | Should -Be Partial
        $script:IR.Results.Hybrid.Events.Role | Should -Contain 'Actor only'
    }

    It 'quarantines both directions of an interaction mismatch without dropping correctly classified rows' {
        $script:plan.sources[1].kind='NonInteractiveSignIns'
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        $interactive=$script:record.Clone(); $interactive.isInteractive=$true
        $background=$script:record.Clone(); $background.isInteractive=$false; $background.id='background'
        foreach ($leaf in 'a.json','b.json') {
            ConvertTo-Json -InputObject @($interactive,$background) | Set-Content (Join-Path $TestDrive $leaf)
        }
        $result=Export-IRHybridInvestigation $script:path
        $result.UniqueEvents | Should -Be 2
        foreach($i in 0,1) {
            $result.Coverage[$i].Status | Should -Be Partial
            $result.Coverage[$i].SourceMismatches | Should -Be 1
            $result.Coverage[$i].Note | Should -Match 'isInteractive'
        }
        $items=(Get-Content -LiteralPath $result.Json -Raw | ConvertFrom-Json).Events
        ($items | Where-Object Source -eq 'SignIns').IsInteractive | Should -BeTrue
        ($items | Where-Object Source -eq 'NonInteractiveSignIns').IsInteractive | Should -BeFalse
    }

    It 'keeps missing flags unknown and rejects strings without coercing false to true' {
        $bad=$script:record.Clone(); $bad.id='bad'; $bad.isInteractive='false'
        $bad | ConvertTo-Json | Set-Content (Join-Path $TestDrive 'b.json')
        $result=Export-IRHybridInvestigation $script:path
        $result.UniqueEvents | Should -Be 1
        $script:IR.Results.Hybrid.Events[0].IsInteractive | Should -BeNullOrEmpty
        $result.Coverage[0].SourceMismatches | Should -Be 0
        $result.Coverage[1].SourceMismatches | Should -Be 1
        $result.Coverage[1].RejectedRows[0].Reason | Should -Be 'SourceMismatches'
    }

    It 'deduplicates overlaps, retains separate IDs and reports excluded, absent and empty sources' {
        $copy=$script:record.Clone(); $copy.id='a2'
        $late=$script:record.Clone(); $late.id='late'; $late.createdDateTime=$script:plan.endUtc
        ConvertTo-Json -InputObject @($script:record,$copy,$late) -Depth 5 | Set-Content (Join-Path $TestDrive 'b.json')
        $result=Export-IRHybridInvestigation $script:path
        $result.UniqueEvents | Should -Be 2
        $result.Coverage[1].Duplicates | Should -Be 1
        $result.Coverage[2].Status | Should -Be Empty
        $result.Coverage[3].Status | Should -Be Unavailable
        $result.Missing | Should -Contain NonInteractiveSignIns
        (Import-Csv $result.Csv)[0].App | Should -Be "'=example"
        $page=New-IRCaseReport
        $html=Get-Content $page -Raw
        $html | Should -Match '&lt;unsafe&gt;'
        $html | Should -Not -Match '<unsafe>'
        $null=New-IREvidenceManifest
        (Test-IREvidenceManifest).IsValid | Should -BeTrue
        Add-Content $result.Json 'changed'
        (Test-IREvidenceManifest).IsValid | Should -BeFalse
    }
    It 'flags incomplete, unreadable and wrong-tenant data and preserves failed sources' {
        $script:record.tenantId='other'
        ConvertTo-Json -InputObject @($script:record,$script:record) -Depth 5 | Set-Content (Join-Path $TestDrive 'a.json')
        '{bad JSON' | Set-Content (Join-Path $TestDrive 'b.json')
        $result=Export-IRHybridInvestigation $script:path -Limit 1
        $result.Coverage[0].Rejected | Should -Be 1
        $result.Coverage[0].Limited | Should -BeTrue
        $result.Coverage[0].Status | Should -Be Partial
        $result.Coverage[1].Status | Should -Be Unavailable
        $result.UniqueEvents | Should -Be 0
        $result.Csv | Should -BeNullOrEmpty
        Test-Path -LiteralPath $result.Json | Should -BeTrue
    }
    It 'does not let an input plan request network access, path traversal or tenant changes' {
        Mock Read-IRSecurityEvent { throw 'remote' }
        Mock Connect-IRGraph { throw 'remote' }
        $script:plan.sources=@(@{kind='SignIns';file='../elsewhere.json'})
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        (Export-IRHybridInvestigation $script:path).Coverage[0].Status | Should -Be Unavailable
        $script:plan.sources=@(@{kind='Security';file='server'})
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        { Export-IRHybridInvestigation $script:path } | Should -Throw '*source*'
        $script:plan.tenantId='other'
        $script:plan | ConvertTo-Json -Depth 8 | Set-Content $script:path
        { Export-IRHybridInvestigation $script:path } | Should -Throw '*mismatch*'
        Should -Invoke Read-IRSecurityEvent -Times 0
        Should -Invoke Connect-IRGraph -Times 0
    }
    It 'runs the documented offline example and excludes the unrelated account behind a shared gateway' {
        Mock Read-IRSecurityEvent { throw 'No computer access expected' }
        Mock Connect-IRGraph { throw 'No cloud access expected' }
        $result = Export-IRHybridInvestigation -PlanPath (Join-Path $PSScriptRoot '../examples/hybrid/plan.json')
        $result.UniqueEvents | Should -Be 5
        $result.Missing | Should -Contain 'NonInteractiveSignIns'
        $rows = @(Import-Csv -LiteralPath $result.Csv)
        ($rows.Activity -join '/') | Should -Be 'Account locked/Reset step/Reset completed/Sign-in succeeded/Logon succeeded'
        $rows.RecordId | Should -Not -Contain '41'
        $rows[-1].RecordId | Should -Be '42'
        $rows[0].Caller | Should -Be 'SHARED-GATEWAY'
        $html = (ConvertTo-IRHybridHtml) -join [Environment]::NewLine
        $html | Should -Match 'AD/Entra preview'
        $html | Should -Match 'Live Entra validation is pending'
        Should -Invoke Read-IRSecurityEvent -Times 0
        Should -Invoke Connect-IRGraph -Times 0
    }
}
