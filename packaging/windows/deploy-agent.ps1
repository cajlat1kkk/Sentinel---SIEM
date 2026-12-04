param(
    [string]$ShareRoot = '\\server\share\sentinel',
    [string]$TargetVersion = '0.4.0'
)
$ErrorActionPreference = 'Stop'
$msiPath = Join-Path $ShareRoot 'sentinel-agent.msi'
$bundleZip = Join-Path $ShareRoot ("bundles\" + $env:COMPUTERNAME + '.zip')
$installed = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'Sentinel SIEM Agent' } | Select-Object -First 1

if (-not $installed -or $installed.DisplayVersion -ne $TargetVersion) {
    if (-not (Test-Path $msiPath)) { throw "MSI not found: $msiPath" }
    $log = Join-Path $env:TEMP 'sentinel-agent-msi.log'
    $proc = Start-Process msiexec.exe -ArgumentList "/i `"$msiPath`" /qn /norestart /l*v `"$log`"" -Wait -PassThru
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "msiexec failed with exit code $($proc.ExitCode)"
    }
}

$svc = Get-Service -Name SentinelAgent -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {
    if (-not (Test-Path $bundleZip)) { throw "Endpoint bundle not found: $bundleZip" }
    $stage = Join-Path $env:ProgramData 'Sentinel\gpo-stage'
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force $stage | Out-Null
    & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Expand-Archive -Path $bundleZip -DestinationPath $stage -Force
    $installer = Join-Path $env:ProgramFiles 'Sentinel SIEM\bin\install-service.ps1'
    & $installer -Role agent -ConfigPath (Join-Path $stage 'agent.json') -BinaryDirectory (Join-Path $env:ProgramFiles 'Sentinel SIEM\bin')
    Remove-Item -Recurse -Force $stage
}

