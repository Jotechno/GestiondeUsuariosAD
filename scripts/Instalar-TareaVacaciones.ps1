param(
    [string]$TaskName = 'GestionUsuarios_VacacionesDiarias',
    [string]$HoraEjecucion = '00:05',
    [switch]$Desinstalar
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
$processorScript = Join-Path $scriptDir 'Procesar-Vacaciones.ps1'

if ($Desinstalar) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Write-Host "[OK] Tarea programada '$TaskName' eliminada correctamente."
    } else {
        Write-Host "[INFO] La tarea programada '$TaskName' no existe en este equipo."
    }
    exit 0
}

if (-not (Test-Path -Path $processorScript -PathType Leaf)) {
    throw "No se encontro el script ejecutor en: $processorScript"
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ([string]::IsNullOrWhiteSpace($currentUser)) {
    throw "No fue posible identificar el usuario actual de Windows."
}

$psArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$processorScript`" -Origin Automatico"

$action = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument $psArgs `
    -WorkingDirectory $scriptDir

$trigger = New-ScheduledTaskTrigger -Daily -At $HoraEjecucion

# Ejecucion bajo la sesion interactiva del usuario logueado (sin guardar contrasena)
$principal = New-ScheduledTaskPrincipal `
    -UserId $currentUser `
    -LogonType Interactive `
    -RunLevel Limited

# StartWhenAvailable recupera ejecuciones perdidas si el equipo estuvo apagado a las 00:05
$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

$description = 'Barrido diario automatico de Vacaciones Programadas (inhabilitacion al inicio y reactivacion al regreso con salvaguarda anti-retirados).'

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description $description `
    -Force | Out-Null

$verifiedTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
Write-Host "=================================================================="
Write-Host "  TAREA PROGRAMADA INSTALADA CORRECTAMENTE"
Write-Host "=================================================================="
Write-Host "  Nombre             : $($verifiedTask.TaskName)"
Write-Host "  Usuario (Sesion)   : $currentUser (Interactive - sin clave)"
Write-Host "  Hora diaria        : $HoraEjecucion"
Write-Host "  StartWhenAvailable : $($verifiedTask.Settings.StartWhenAvailable)"
Write-Host "  Script ejecutado   : $processorScript"
Write-Host "=================================================================="
