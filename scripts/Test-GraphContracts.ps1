#Requires -Version 7.6
[CmdletBinding()]
param([string]$ScriptPath = (Join-Path $PSScriptRoot '../M365-IR-Console.ps1'))

$ErrorActionPreference = 'Stop'
$parseErrors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $ScriptPath).Path, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors }
$sites = $tree.FindAll({
    param($node)
    $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -match '^[A-Za-z]+-Mg'
}, $true)
if (-not $sites.Count) { throw 'No Graph calls found.' }
foreach ($site in $sites) {
    $cmd = Get-Command -Name $site.GetCommandName() -ErrorAction Stop
    if ($cmd.Source -notlike 'Microsoft.Graph.*' -or $cmd.Source -like 'Microsoft.Graph.Beta*') {
        throw "Unexpected module for $cmd at line $($site.Extent.StartLineNumber)."
    }
    $names = @($site.CommandElements | Where-Object {
        $_ -is [Management.Automation.Language.CommandParameterAst]
    } | ForEach-Object ParameterName)
    $compatible = @($cmd.ParameterSets | Where-Object {
        $supported = @($_.Parameters.Name)
        -not @($names | Where-Object { $_ -notin $supported }).Count
    })
    if (-not $compatible.Count) {
        throw "No matching parameter set for $cmd at line $($site.Extent.StartLineNumber) with $($names -join ', ')."
    }
}
$connect = Get-Command Connect-MgGraph
foreach ($name in 'ContextScope','TenantId','UseDeviceCode','Scopes','NoWelcome') {
    if (-not $connect.Parameters.ContainsKey($name)) { throw "Connect-MgGraph no longer accepts $name." }
}
"Verified $($sites.Count) Graph call sites and the connection options."
