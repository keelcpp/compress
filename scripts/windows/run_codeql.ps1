param(
    [ValidateSet('code-scanning', 'security-extended', 'security-and-quality', 'code-quality')]
    [string]$Suite = 'security-extended',
    [string[]]$ExcludeRules = @('cpp/poorly-documented-function'),
    [switch]$IncludeTests,
    [switch]$ReuseDb,
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:MSBUILDDISABLENODEREUSE = '1'

$RepoRoot      = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$RepoName      = [System.IO.Path]::GetFileName($RepoRoot)
$BuildRoot     = Join-Path $RepoRoot 'build-codeql'
$CmakeBuildDir = Join-Path $BuildRoot 'build'
$DbDir         = Join-Path $BuildRoot 'db'
$ReportDir     = Join-Path $BuildRoot 'report'

# Locate CodeQL CLI
$CodeqlCandidates = @(
    $(if ($env:CODEQL_DIR) { Join-Path $env:CODEQL_DIR 'codeql.exe' }),
    $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Programs\codeql\codeql.exe' }),
    'C:\Tools\codeql\codeql.exe',
    'C:\Program Files\codeql\codeql.exe'
)
$CodeqlCmd = $CodeqlCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $CodeqlCmd) {
    $cmdObj = Get-Command codeql.exe -ErrorAction SilentlyContinue
    if (-not $cmdObj) { $cmdObj = Get-Command codeql -ErrorAction SilentlyContinue }
    if ($cmdObj) { $CodeqlCmd = $cmdObj.Source }
}
if (-not $CodeqlCmd) {
    throw 'CodeQL CLI (codeql.exe) not found. Install CodeQL Bundle into %LOCALAPPDATA%\Programs\codeql or set CODEQL_DIR.'
}

if ($Clean -and (Test-Path $BuildRoot)) {
    Remove-Item -Recurse -Force $BuildRoot
}
New-Item -ItemType Directory -Force -Path $BuildRoot     | Out-Null
New-Item -ItemType Directory -Force -Path $CmakeBuildDir | Out-Null
New-Item -ItemType Directory -Force -Path $ReportDir     | Out-Null

$DbReady = $ReuseDb -and (Test-Path (Join-Path $DbDir 'codeql-database.yml'))

if (-not $DbReady) {
    # 1. Configure CMake solution & pre-build dependencies outside CodeQL tracing
    Write-Host ("==> [{0}] Configuring CMake in build-codeql/build..." -f $RepoName) -ForegroundColor Cyan
    $CmakeCfgArgs = @('-S', $RepoRoot, '-B', $CmakeBuildDir)
    $RootCmakeLists = Join-Path $RepoRoot 'CMakeLists.txt'
    if ((Test-Path $RootCmakeLists) -and (Select-String -Path $RootCmakeLists -Pattern 'highway' -SimpleMatch -Quiet)) {
        $HwyCandidates = @(
            (Join-Path $RepoRoot 'build\_deps\highway-src\CMakeLists.txt'),
            (Join-Path $RepoRoot '..\fft\build\_deps\highway-src\CMakeLists.txt')
        )
        foreach ($hc in $HwyCandidates) {
            if (Test-Path $hc) {
                $CmakeCfgArgs += ('-DFETCHCONTENT_SOURCE_DIR_HIGHWAY=' + (Resolve-Path (Split-Path -Parent $hc)).Path)
                break
            }
        }
    }
    cmake @CmakeCfgArgs
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed for $RepoName" }

    $SkipNames = @(
        'ALL_BUILD', 'ZERO_CHECK', 'INSTALL', 'PACKAGE', 'RUN_TESTS',
        'Experimental', 'Nightly', 'Continuous', 'NightlyMemoryCheck'
    )
    $OwnTargets = @(Get-ChildItem -Path $CmakeBuildDir -Filter '*.vcxproj' | ForEach-Object {
        [System.IO.Path]::GetFileNameWithoutExtension($_.Name)
    } | Where-Object {
        $stem = $_
        $keep = ($SkipNames -notcontains $stem) -and
                ($stem -notlike '*_os_stl_guard*') -and
                ($stem -notlike '*_keel_guidelines*') -and
                ($stem -notlike 'bench_*')
        if (-not $IncludeTests -and ($stem -like 'test_*')) {
            $keep = $false
        }
        $keep
    })

    if (-not $OwnTargets -or $OwnTargets.Count -eq 0) {
        throw "No analyzable C++ targets found in $CmakeBuildDir"
    }

    Write-Host ("==> [{0}] Pre-building dependencies for ({1})..." -f $RepoName, ($OwnTargets -join ', ')) -ForegroundColor Cyan
    $PreBuildArgs = @('--build', $CmakeBuildDir, '--config', 'Release', '-j', '--target') + $OwnTargets
    cmake @PreBuildArgs
    if ($LASTEXITCODE -ne 0) { throw "Dependency pre-build failed for $RepoName" }

    # 2. Generate clean trace script that rebuilds ONLY this repository's own targets
    $TraceBat = Join-Path $BuildRoot 'trace_build.cmd'
    $BatLines = @('@echo off', 'setlocal', 'set MSBUILDDISABLENODEREUSE=1')
    foreach ($t in $OwnTargets) {
        $BatLines += ('cmake --build "{0}" --config Release --target {1} -- /t:Rebuild /p:BuildProjectReferences=false /m /nr:false /nologo /v:minimal' -f $CmakeBuildDir, $t)
        $BatLines += 'if errorlevel 1 exit /b %errorlevel%'
    }
    Set-Content -Path $TraceBat -Value ($BatLines -join "`r`n") -Encoding ASCII

    Write-Host ("==> [{0}] Creating CodeQL database (tracing: {1})..." -f $RepoName, ($OwnTargets -join ', ')) -ForegroundColor Cyan
    & $CodeqlCmd database create $DbDir `
        --language=cpp `
        --source-root=$RepoRoot `
        --threads=0 `
        --overwrite `
        --command=$TraceBat
    if ($LASTEXITCODE -ne 0) { throw "CodeQL database creation failed for $RepoName" }
} else {
    Write-Host ("==> [{0}] Reusing existing CodeQL database in build-codeql/db..." -f $RepoName) -ForegroundColor Cyan
}

# 3. Run CodeQL query suite
$SuiteSpec = "codeql/cpp-queries:codeql-suites/cpp-$Suite.qls"
$RawSarif  = Join-Path $ReportDir "codeql-$Suite-raw.sarif"
$OutSarif  = Join-Path $ReportDir "codeql-$Suite.sarif"
$OutTxt    = Join-Path $ReportDir "codeql-$Suite.txt"
foreach ($f in @($RawSarif, $OutSarif, $OutTxt)) {
    if (Test-Path $f) { Remove-Item -Force $f }
}

Write-Host ("==> [{0}] Analyzing CodeQL database ({1})..." -f $RepoName, $Suite) -ForegroundColor Cyan
& $CodeqlCmd database analyze $DbDir $SuiteSpec `
    --format=sarifv2.1.0 `
    --sarif-add-snippets `
    --threads=0 `
    --output=$RawSarif
if ($LASTEXITCODE -ne 0) { throw "CodeQL analysis failed for $RepoName" }
if (-not (Test-Path $RawSarif)) { throw "CodeQL did not produce SARIF report: $RawSarif" }

# 4. Filter alerts strictly to this repository's include/ and src/ (plus tests/ when -IncludeTests)
Add-Type -AssemblyName System.Web.Extensions
$Serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$Serializer.MaxJsonLength  = [int]::MaxValue
$Serializer.RecursionLimit = 512

$SarifObj = $Serializer.DeserializeObject([System.IO.File]::ReadAllText($RawSarif, [System.Text.Encoding]::UTF8))
$AllowedPrefixes = @('include/', 'src/')
if ($IncludeTests) {
    $AllowedPrefixes += 'tests/'
}
$RepoUriPrefix = ('file:///' + ($RepoRoot.Replace('\', '/').TrimEnd('/')) + '/')

$IgnoreRules = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($er in $ExcludeRules) {
    if ($er -and $er.Trim() -ne '') { [void]$IgnoreRules.Add($er.Trim()) }
}
$IgnoreFile = Join-Path $RepoRoot '.codeqlignore'
if (Test-Path $IgnoreFile) {
    Get-Content -Path $IgnoreFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -ne '' -and -not $line.StartsWith('#')) {
            [void]$IgnoreRules.Add($line)
        }
    }
}

$FilteredFindings = New-Object System.Collections.Generic.List[object]

foreach ($run in $SarifObj['runs']) {
    if (-not $run.ContainsKey('results') -or $null -eq $run['results']) { continue }
    $KeptResults = New-Object System.Collections.ArrayList
    foreach ($res in $run['results']) {
        $relUri = $null
        $startLine = 1
        $startCol  = 1
        if ($res.ContainsKey('locations') -and $res['locations'].Count -gt 0) {
            $loc0 = $res['locations'][0]
            if ($loc0.ContainsKey('physicalLocation')) {
                $phys = $loc0['physicalLocation']
                if ($phys.ContainsKey('artifactLocation') -and $phys['artifactLocation'].ContainsKey('uri')) {
                    $u = [string]$phys['artifactLocation']['uri']
                    $u = $u.Replace('\', '/')
                    if ($u.StartsWith($RepoUriPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $u = $u.Substring($RepoUriPrefix.Length)
                    }
                    $relUri = $u.TrimStart('/')
                }
                if ($phys.ContainsKey('region')) {
                    $reg = $phys['region']
                    if ($reg.ContainsKey('startLine'))   { $startLine = [int]$reg['startLine'] }
                    if ($reg.ContainsKey('startColumn')) { $startCol  = [int]$reg['startColumn'] }
                }
            }
        }
        if (-not $relUri) { continue }
        $matched = $false
        foreach ($pfx in $AllowedPrefixes) {
            if ($relUri.StartsWith($pfx, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matched = $true
                break
            }
        }
        if (-not $matched) { continue }

        $ruleId = if ($res.ContainsKey('ruleId')) { [string]$res['ruleId'] } else { 'unknown' }
        if ($IgnoreRules.Contains($ruleId) -or $IgnoreRules.Contains("$ruleId`:$relUri")) { continue }

        [void]$KeptResults.Add($res)
        $level  = if ($res.ContainsKey('level'))  { [string]$res['level'] }  else { 'warning' }
        $msgTxt = ''
        if ($res.ContainsKey('message') -and $res['message'].ContainsKey('text')) {
            $msgTxt = ([string]$res['message']['text']) -replace '\r?\n', ' '
        }
        $FilteredFindings.Add([PSCustomObject]@{
            RuleId  = $ruleId
            Level   = $level
            File    = $relUri
            Line    = $startLine
            Column  = $startCol
            Message = $msgTxt
        })
    }
    $run['results'] = $KeptResults.ToArray()
}

[System.IO.File]::WriteAllText($OutSarif, $Serializer.Serialize($SarifObj), [System.Text.Encoding]::UTF8)

if ($FilteredFindings.Count -gt 0) {
    $SummaryLines = New-Object System.Collections.Generic.List[string]
    foreach ($f in $FilteredFindings) {
        $lineStr = ("[{0}] ({1}) {2}:{3}:{4}: {5}" -f $f.RuleId, $f.Level, $f.File, $f.Line, $f.Column, $f.Message)
        $SummaryLines.Add($lineStr)
    }
    [System.IO.File]::WriteAllLines($OutTxt, $SummaryLines, [System.Text.Encoding]::UTF8)

    Write-Host ("`n==> [{0}] CodeQL found {1} issue(s) ({2}):" -f $RepoName, $FilteredFindings.Count, $Suite) -ForegroundColor Yellow
    foreach ($s in $SummaryLines) {
        Write-Host ("  " + $s)
    }
    Write-Host ("`nSARIF report: {0}" -f $OutSarif) -ForegroundColor Yellow
    exit 2
} else {
    [System.IO.File]::WriteAllText($OutTxt, "PASSED (0 findings for $Suite)`n", [System.Text.Encoding]::UTF8)
    Write-Host ("==> [{0}] CodeQL PASSED (0 findings for {1})" -f $RepoName, $Suite) -ForegroundColor Green
    Write-Host ("    SARIF report: {0}" -f $OutSarif) -ForegroundColor DarkGray
    exit 0
}
