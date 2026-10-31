param(
    [string] $Repository = 'Bradesco-Scanner-PC',
    [switch] $Public
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

foreach ($name in @('git', 'gh')) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        throw "Instale $name antes de executar este script."
    }
}
gh auth status
if ($LASTEXITCODE -ne 0) { throw 'Execute gh auth login antes de publicar.' }
if (-not (Test-Path '.git')) { git init -b main }
git add -- .
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    git commit -m 'Add Bradesco Scanner PC WPF forensic application'
}

$remote = git remote get-url origin 2>$null
if (-not $remote) {
    $visibility = if ($Public) { '--public' } else { '--private' }
    gh repo create $Repository $visibility --source . --remote origin --push
    if ($LASTEXITCODE -ne 0) { throw 'Falha ao criar o repositório.' }
} else {
    git push -u origin HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Falha no git push.' }
}
Write-Host 'Concluído. Consulte a aba Actions do repositório para baixar o .exe.' -ForegroundColor Green
