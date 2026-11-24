param(
    [string]$StorePath = '',
    [string]$LogPath = '',
    [string]$Origin = 'Automatico',
    [Nullable[DateTime]]$ReferenceDate = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
$adServicePath = Join-Path $scriptDir 'ad-service.ps1'

if (-not (Test-Path -Path $adServicePath -PathType Leaf)) {
    throw "No se encontro el archivo de servicio AD en: $adServicePath"
}

. $adServicePath

try {
    $syncResult = Invoke-VacationScheduleSync `
        -StorePath $StorePath `
        -LogPath $LogPath `
        -ReferenceDate $ReferenceDate `
        -Origin $Origin

    Write-Host "[VACACIONES][$Origin] $($syncResult.message)"

    if ($syncResult.alerts.Count -gt 0) {
        foreach ($alerta in $syncResult.alerts) {
            Write-Host "[ALERTA] $alerta"
        }
    }

    if (-not $syncResult.success) {
        exit 1
    }
    exit 0
} catch {
    $fatalMsg = "Error fatal en Procesar-Vacaciones.ps1 ($Origin): $($_.Exception.Message)"
    try {
        Write-VacationLog -Level 'ERROR' -LogPath $LogPath -Message $fatalMsg
    } catch {}
    Write-Error $fatalMsg
    exit 1
}
