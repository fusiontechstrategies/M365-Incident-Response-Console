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
