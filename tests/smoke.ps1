$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
foreach ($path in 'CMakeLists.txt', 'README.md', 'src/main.cpp', 'docs/report-schema.md') {
    if (-not (Test-Path (Join-Path $root $path))) { throw "Missing project file: $path" }
}
$source = Get-Content (Join-Path $root 'src/main.cpp') -Raw
foreach ($token in 'MZ signature', 'PE signature', 'entropy', '--json') {
    if ($source -notmatch [regex]::Escape($token)) { throw "Missing parser behavior: $token" }
}
Write-Host 'PASS: project layout and parser smoke checks'
