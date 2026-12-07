$ErrorActionPreference = "Stop"

$Version = "2.6.0"
$BuildDate = (Get-Date -Format "yyyy-MM-dd")
$GitCommit = (git rev-parse --short HEAD).Trim()

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

Write-Output "=== 1. Generate App Icon & Windows Resources (.syso) ==="
go run .\scripts\gen_icon.go
go run github.com/tc-hib/go-winres@latest make --in .\winres\winres.json --out .\cmd\hopglass\rsrc --arch amd64

Write-Output "=== 2. Compile HopGlass.exe v$Version ($GitCommit, $BuildDate) ==="
New-Item -ItemType Directory -Force -Path ".\dist" | Out-Null
$ldflags = "-s -w -H=windowsgui -X main.Version=$Version -X main.BuildDate=$BuildDate -X main.GitCommit=$GitCommit"
go build -trimpath -ldflags="$ldflags" -o ".\dist\HopGlass.exe" .\cmd\hopglass

$file = Get-Item ".\dist\HopGlass.exe"
$hash = (Get-FileHash ".\dist\HopGlass.exe" -Algorithm SHA256).Hash.ToLower()

Write-Output ("Built: {0} ({1:N2} MB)" -f $file.FullName, ($file.Length / 1MB))
Write-Output ("SHA-256: {0}" -f $hash)

Write-Output "=== 3. Update server-templates/latest.json (UTF-8 safe, Windows section only) ==="
$manifestPath = (Resolve-Path ".\server-templates\latest.json").Path
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$rawJson = [System.IO.File]::ReadAllText($manifestPath, $utf8NoBom)
$winUrl = "https://update.pcheck.info/hopglass/HopGlass-$Version-win64.exe"
$winFile = "HopGlass-$Version-win64.exe"
$rawJson = ([regex]'"version"\s*:\s*"[^"]*"').Replace($rawJson, "`"version`": `"$Version`"", 1)
$rawJson = ([regex]'"release_date"\s*:\s*"[^"]*"').Replace($rawJson, "`"release_date`": `"$BuildDate`"", 1)
$rawJson = ([regex]'"download_url"\s*:\s*"[^"]*"').Replace($rawJson, "`"download_url`": `"$winUrl`"", 1)
$rawJson = ([regex]'"sha256"\s*:\s*"[^"]*"').Replace($rawJson, "`"sha256`": `"$hash`"", 1)
$rawJson = [regex]::Replace($rawJson, '(?s)("windows_amd64"\s*:\s*\{[^{}]*?"download_url"\s*:\s*")[^"]*(")', "`${1}$winUrl`${2}")
$rawJson = [regex]::Replace($rawJson, '(?s)("windows_amd64"\s*:\s*\{[^{}]*?"sha256"\s*:\s*")[^"]*(")', "`${1}$hash`${2}")
$rawJson = [regex]::Replace($rawJson, '(?s)("windows_amd64"\s*:\s*\{[^{}]*?"filename"\s*:\s*")[^"]*(")', "`${1}$winFile`${2}")
[System.IO.File]::WriteAllText($manifestPath, $rawJson, $utf8NoBom)
Write-Output "Updated server-templates/latest.json cleanly (UTF-8)"
