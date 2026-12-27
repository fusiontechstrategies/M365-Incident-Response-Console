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
