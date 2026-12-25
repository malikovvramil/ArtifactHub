# Downloads the forensic tools ArtifactHub runs, from their own publishers, into tools\
# beside this script. Nothing is installed system-wide and nothing needs administrator rights.
#
#   powershell -ExecutionPolicy Bypass -File .\get-tools.ps1          the tools and rule sets
#   powershell -ExecutionPolicy Bypass -File .\get-tools.ps1 -Gui     also Timeline and Registry Explorer
#
# Each tool keeps its own licence; see the pages below. A download that does not have the
# expected checksum or publisher signature is thrown away. A Zimmerman tool that is already
# there is checked again and, if it no longer passes, downloaded again.
param([switch]$Gui)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads many times slower
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$tools = Join-Path $PSScriptRoot 'tools'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('artifacthub-' + [guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $tools, $temp | Out-Null
$problems = @()

function Save-Download($url, $sha256) {
    $file = Join-Path $temp ([IO.Path]::GetFileName($url))
    Invoke-WebRequest -Uri $url -OutFile $file -UseBasicParsing
    if ($sha256 -and (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $sha256) {
        throw "$url does not have the expected SHA-256"
    }
    return $file
}

# A rule set or program with a fixed version: checked by its SHA-256.
function Install-Pinned($name, $url, $sha256, $folder, $proof) {
    if (Test-Path -LiteralPath (Join-Path $folder $proof)) { Write-Host "  $name - already there"; return }
    Write-Host "  $name ..."
    try {
        $zip = Save-Download $url $sha256
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        Expand-Archive -LiteralPath $zip -DestinationPath $folder -Force
    } catch { $script:problems += "${name}: $($_.Exception.Message)" }
}

# Eric Zimmerman's tools are always the newest build: checked by the publisher's signature,
# as ArtifactHub does again before it runs one.
function Test-Signed($path) {
    $s = Get-AuthenticodeSignature -LiteralPath $path
    return $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject.StartsWith('CN=ZimTech LLC,')
}

# The files a tool loads as code, which ArtifactHub checks too: the program, every DLL beside it
# and every DLL under Plugins.
function Get-Loaded($program) {
    $program
    Get-ChildItem -LiteralPath $program.DirectoryName -File -Force | Where-Object { $_.Extension -eq '.dll' }
    $plugins = Join-Path $program.DirectoryName 'Plugins'
    if (Test-Path -LiteralPath $plugins -PathType Container) {
        Get-ChildItem -LiteralPath $plugins -File -Force -Recurse | Where-Object { $_.Extension -eq '.dll' }
    }
}

# SQLite's own library comes unsigned with some tools. Its SHA-256 is noted beside it as it
# comes from the publisher's download, and ArtifactHub refuses another one later. That does not
# vouch for the download itself, and whoever can write to the folder can change both.
function Test-Tool($program) {
    foreach ($file in Get-Loaded $program) {
        if (Test-Signed $file.FullName) { continue }
        if ($file.DirectoryName -ne $program.DirectoryName -or $file.Name -ne 'e_sqlite3.dll') {
            throw "$($file.Name) is not signed by ZimTech LLC"
        }
        $record = "$($file.FullName).sha256"
        if (-not (Test-Path -LiteralPath $record)) { throw "$($file.Name) is unsigned and there is no record of its download" }
        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne "$(Get-Content -LiteralPath $record -Raw)".Trim()) {
            throw "$($file.Name) is not the file that was downloaded"
        }
    }
}

function Install-Zimmerman($name) {
    $folder = Join-Path $tools "ez\$name"
    try {
        $there = Get-ChildItem -LiteralPath $folder -Recurse -Filter "$name.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($there) {
            try {
                Test-Tool $there
                Write-Host "  $name - already there"
                return
            } catch { Write-Warning "${name}: $($_.Exception.Message); downloading it again" }
        } else { Write-Host "  $name ..." }
        $zip = Save-Download "https://download.ericzimmermanstools.com/net9/$name.zip" $null
        $fresh = Join-Path $temp $name
        Expand-Archive -LiteralPath $zip -DestinationPath $fresh -Force
        $program = Get-ChildItem -LiteralPath $fresh -Recurse -Filter "$name.exe" | Select-Object -First 1
        if (-not $program) { throw 'the download has no program in it' }
        $library = Join-Path $program.DirectoryName 'e_sqlite3.dll'
        if (Test-Path -LiteralPath $library) {
            Set-Content -LiteralPath "$library.sha256" -Value (Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash -Encoding ascii
        }
        Test-Tool $program
        New-Item -ItemType Directory -Force -Path (Split-Path $folder) | Out-Null
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
        Move-Item -LiteralPath $fresh -Destination $folder
    } catch { $script:problems += "${name}: $($_.Exception.Message)" }
}

try {
    Write-Host "Eric Zimmerman's tools (https://ericzimmerman.github.io/)"
    $names = 'AmcacheParser', 'AppCompatCacheParser', 'EvtxECmd', 'JLECmd', 'LECmd', 'MFTECmd', 'PECmd', 'RBCmd',
        'RECmd', 'RecentFileCacheParser', 'SBECmd', 'SrumECmd', 'SumECmd', 'SQLECmd', 'WxTCmd'
    if ($Gui) { $names += 'TimelineExplorer', 'RegistryExplorer' }
    foreach ($name in $names) { Install-Zimmerman $name }

    Write-Host 'Memory, YARA and Sigma'
    Install-Pinned 'Volatility 3 (2.28.2)' 'https://github.com/volatilityfoundation/volatility3/releases/download/v2.28.2/volatility3-win-exes-2.28.2.zip' '7ccd2394589bf15d88fb20b242157b93771bce26c0b3aafbba8f2c168a337fa5' (Join-Path $tools 'volatility3\bin') 'vol.exe'
    Install-Pinned 'YARA-X library (1.25.0)' 'https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip' '62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1' (Join-Path $tools 'yara-x-capi') 'yara_x_capi.dll'
    Install-Pinned 'YARA Forge core rules (20261220)' 'https://github.com/YARAHQ/yara-forge/releases/download/20261220/yara-forge-rules-core.zip' '00db238d1f9308d47faa636b66d8ba798a328c860c00de7213d41d929bca7163' (Join-Path $tools 'yara-forge') 'packages\core\yara-rules-core.yar'
    Install-Pinned 'Sigma core rules (r2026-07-01)' 'https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_core.zip' '45ccbd62cbf0d7ccca6f44eaa010f86bb24f082b5411c5e22c71907e7770ee46' (Join-Path $tools 'sigma') 'rules'
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}

# Two things that are installed system-wide are only looked for.
Write-Host ''
$needed = @(Get-ChildItem -LiteralPath (Join-Path $tools 'ez') -Recurse -Filter '*.runtimeconfig.json' -ErrorAction SilentlyContinue |
    ForEach-Object { if ((Get-Content -LiteralPath $_.FullName -Raw) -match '"tfm"\s*:\s*"net(\d+)\.') { [int]$Matches[1] } } | Sort-Object -Unique)
$have = @()
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    $have = @(dotnet --list-runtimes | ForEach-Object { if ($_ -match '^Microsoft\.(NETCore|WindowsDesktop)\.App (\d+)\.') { [int]$Matches[2] } })
}
foreach ($version in $needed) {
    if ($have -notcontains $version) {
        Write-Warning ".NET $version Desktop Runtime is needed by the tools: winget install Microsoft.DotNet.DesktopRuntime.$version"
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'))) {
    Write-Warning 'Wireshark is needed for packet captures only: winget install WiresharkFoundation.Wireshark'
}
if ($problems) {
    Write-Host ''
    $problems | ForEach-Object { Write-Warning $_ }
    Write-Host 'Some downloads failed. Run the script again to retry only those.'
    exit 1
}
Write-Host 'Done. Start artifacthub.exe.'
