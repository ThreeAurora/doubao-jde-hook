$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$rows = @()
foreach ($root in @('HKCU:\Software\Microsoft\CTF\TIP', 'HKLM:\SOFTWARE\Microsoft\CTF\TIP')) {
    if (-not (Test-Path -LiteralPath $root)) {
        continue
    }
    foreach ($tip in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $tipProperties = Get-ItemProperty -LiteralPath $tip.PSPath -ErrorAction SilentlyContinue
        $description = [string]$tipProperties.Description
        $profileRoot = Join-Path $tip.PSPath 'LanguageProfile'
        if (-not (Test-Path -LiteralPath $profileRoot)) {
            continue
        }
        foreach ($language in Get-ChildItem -LiteralPath $profileRoot -ErrorAction SilentlyContinue) {
            foreach ($profile in Get-ChildItem -LiteralPath $language.PSPath -ErrorAction SilentlyContinue) {
                $profileProperties = Get-ItemProperty -LiteralPath $profile.PSPath -ErrorAction SilentlyContinue
                $rows += [pscustomobject]@{
                    Root = $root
                    CLSID = $tip.PSChildName
                    Description = $description
                    Language = $language.PSChildName
                    Profile = $profile.PSChildName
                    ProfileDescription = [string]$profileProperties.Description
                    Enable = $profileProperties.Enable
                }
            }
        }
    }
}

$rows | ConvertTo-Json -Depth 3
