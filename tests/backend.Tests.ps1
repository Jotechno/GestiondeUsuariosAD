param(
    [switch]$IncludeLiveHttpTests,
    [string]$LiveTestPassword = ''
)

if ([string]::IsNullOrWhiteSpace($LiveTestPassword)) {
    $randomNum = Get-Random -Minimum 1000 -Maximum 9999
    $LiveTestPassword = "SoporteTI#${randomNum}xZ!"
}

# Pruebas automatizadas de reglas de negocio de Active Directory y Controlador HTTP del Backend
# RESTRICCION ESTRICTA: Todas las pruebas utilizan unica y exclusivamente la cuenta 'henkia.pruebas'.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
$projectRoot = Split-Path -Parent $scriptDir
$adServicePath = Join-Path (Join-Path $projectRoot 'scripts') 'ad-service.ps1'
$serverScriptPath = Join-Path (Join-Path $projectRoot 'scripts') 'server.ps1'

. $adServicePath

$totalTests = 0
$passedTests = 0
$failedTests = 0

function Assert-Condition {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TestName,
        [Parameter(Mandatory = $true)]
        [bool]$Condition,
        [string]$FailureMessage = 'La condicion evaluada fue falsa.'
    )

    $script:totalTests++
    if ($Condition) {
        $script:passedTests++
        Write-Host "[PASS] $TestName"
    } else {
        $script:failedTests++
        Write-Host "[FAIL] $TestName -> $FailureMessage"
    }
}

Write-Host "=== 1. Pruebas de Reglas de Negocio - Desbloqueo (ad-service.ps1) ==="

# Validacion de grupo delegado de Mesa de Ayuda en $AuthorizedADGroups
Assert-Condition -TestName "Control de Acceso: Incluye grupo delegado 'Creacion Cuentas y Equipos' en AuthorizedADGroups" `
    -Condition ('Creacion Cuentas y Equipos' -in $script:AuthorizedADGroups)

# Validacion de formato de usuario (con punto y de un solo nombre sin punto)
Assert-Condition -TestName "Formato con punto 'henkia.pruebas' es aceptado" `
    -Condition (Test-ValidUsernameFormat -Username 'henkia.pruebas')

Assert-Condition -TestName "Formato de un solo nombre sin punto 'henkiapruebas' es aceptado" `
    -Condition (Test-ValidUsernameFormat -Username 'henkiapruebas')

Assert-Condition -TestName "Formato con letra ñ en SamAccountName ('ronald.castañeda') es aceptado" `
    -Condition (Test-ValidUsernameFormat -Username "ronald.casta$([char]0x00F1)eda")

Assert-Condition -TestName "Formato con espacios intermedios es rechazado" `
    -Condition (-not (Test-ValidUsernameFormat -Username 'henkia pruebas'))

Assert-Condition -TestName "Intento de inyeccion de caracteres especiales es rechazado" `
    -Condition (-not (Test-ValidUsernameFormat -Username 'henkia.pruebas; whoami'))

Assert-Condition -TestName "Formato vacio es rechazado en Invoke-UserUnlock (HTTP 400)" `
    -Condition ((Invoke-UserUnlock -Username '').code -eq 'INVALID_FORMAT')

# Escenario 1: Usuario no existe en AD (Mock)
$unlockCalledScenario1 = $false
$resNotFound = Invoke-UserUnlock -Username 'henkia.pruebas' `
    -GetUserCommand { param($u) return $null } `
    -UnlockAccountCommand { param($u) $script:unlockCalledScenario1 = $true }

Assert-Condition -TestName "Escenario 1 (Usuario inexistente): retorna HTTP 404 y USER_NOT_FOUND" `
    -Condition ($resNotFound.httpStatus -eq 404 -and $resNotFound.code -eq 'USER_NOT_FOUND' -and -not $resNotFound.success)

Assert-Condition -TestName "Escenario 1 (Usuario inexistente): NO ejecuta Unlock-ADAccount" `
    -Condition (-not $unlockCalledScenario1)

# Escenario 2: Usuario INHABILITADO (Disabled) y bloqueado -> Regla de Negocio: NO desbloquear
$unlockCalledScenario2 = $false
$resDisabled = Invoke-UserUnlock -Username 'henkia.pruebas' `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Usuario de Pruebas Inhabilitado'
            Enabled        = $false
            LockedOut      = $true
        }
    } `
    -UnlockAccountCommand { param($u) $script:unlockCalledScenario2 = $true }

Assert-Condition -TestName "Escenario 2 (Usuario inhabilitado): retorna HTTP 422 y ACCOUNT_DISABLED" `
    -Condition ($resDisabled.httpStatus -eq 422 -and $resDisabled.code -eq 'ACCOUNT_DISABLED' -and -not $resDisabled.success)

Assert-Condition -TestName "Escenario 2 (Usuario inhabilitado): NO ejecuta Unlock-ADAccount aunque LockedOut sea True" `
    -Condition (-not $unlockCalledScenario2)

# Escenario 3: Usuario HABILITADO (Enabled) pero NO bloqueado (LockedOut = False)
$unlockCalledScenario3 = $false
$resNotLocked = Invoke-UserUnlock -Username 'henkia.pruebas' `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Usuario de Pruebas Activo'
            Enabled        = $true
            LockedOut      = $false
        }
    } `
    -UnlockAccountCommand { param($u) $script:unlockCalledScenario3 = $true }

Assert-Condition -TestName "Escenario 3 (Usuario habilitado sin bloqueo): retorna HTTP 422 y ACCOUNT_NOT_LOCKED" `
    -Condition ($resNotLocked.httpStatus -eq 422 -and $resNotLocked.code -eq 'ACCOUNT_NOT_LOCKED' -and -not $resNotLocked.success)

Assert-Condition -TestName "Escenario 3 (Usuario habilitado sin bloqueo): NO ejecuta Unlock-ADAccount" `
    -Condition (-not $unlockCalledScenario3)

# Escenario 4: Usuario HABILITADO (Enabled = True) y BLOQUEADO (LockedOut = True)
$unlockCalledScenario4 = $false
$unlockedTargetUser = ''
$resUnlocked = Invoke-UserUnlock -Username 'henkia.pruebas' `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Usuario de Pruebas Bloqueado'
            Enabled        = $true
            LockedOut      = $true
        }
    } `
    -UnlockAccountCommand {
        param($u)
        $script:unlockCalledScenario4 = $true
        $script:unlockedTargetUser = $u
    }

Assert-Condition -TestName "Escenario 4 (Usuario habilitado y bloqueado): retorna HTTP 200 y UNLOCKED_SUCCESS" `
    -Condition ($resUnlocked.httpStatus -eq 200 -and $resUnlocked.code -eq 'UNLOCKED_SUCCESS' -and $resUnlocked.success)

Assert-Condition -TestName "Escenario 4 (Usuario habilitado y bloqueado): EJECUTA Unlock-ADAccount para henkia.pruebas" `
    -Condition ($unlockCalledScenario4 -and $unlockedTargetUser -eq 'henkia.pruebas')

Write-Host "=== 2. Pruebas de Reglas de Negocio - Consulta de Estado y Cambio de Contrasena ==="

# 2.1. Invoke-UserStatusCheck: Cuenta inhabilitada rechaza apertura de modal (HTTP 422)
$statusDisabled = Invoke-UserStatusCheck -Username 'henkia.pruebas' -GetUserCommand {
    param($u)
    return [PSCustomObject]@{
        SamAccountName = $u
        DisplayName    = 'Henkia Pruebas'
        Enabled        = $false
        LockedOut      = $false
    }
}
Assert-Condition -TestName "UserStatusCheck: Cuenta inhabilitada retorna HTTP 422 ACCOUNT_DISABLED" `
    -Condition ($statusDisabled.httpStatus -eq 422 -and $statusDisabled.code -eq 'ACCOUNT_DISABLED' -and -not $statusDisabled.success)

# 2.2. Invoke-UserStatusCheck: Cuenta habilitada retorna HTTP 200 USER_VALID con estado LockedOut
$statusValid = Invoke-UserStatusCheck -Username 'henkia.pruebas' -GetUserCommand {
    param($u)
    return [PSCustomObject]@{
        SamAccountName = $u
        DisplayName    = 'Henkia Pruebas'
        Enabled        = $true
        LockedOut      = $true
    }
}
Assert-Condition -TestName "UserStatusCheck: Cuenta habilitada retorna HTTP 200 USER_VALID y estado lockedOut" `
    -Condition ($statusValid.httpStatus -eq 200 -and $statusValid.code -eq 'USER_VALID' -and $statusValid.user.lockedOut -eq $true)

# 2.3. Invoke-UserPasswordReset: Contrasenas vacias retorna HTTP 400 EMPTY_PASSWORD
$resetEmptyPass = Invoke-UserPasswordReset -Username 'henkia.pruebas' -NewPassword '' -ConfirmPassword ''
Assert-Condition -TestName "PasswordReset: Contrasenas vacias retorna HTTP 400 EMPTY_PASSWORD" `
    -Condition ($resetEmptyPass.httpStatus -eq 400 -and $resetEmptyPass.code -eq 'EMPTY_PASSWORD')

# 2.4. Invoke-UserPasswordReset: Contrasenas que no coinciden retorna HTTP 400 PASSWORD_MISMATCH
$resetMismatch = Invoke-UserPasswordReset -Username 'henkia.pruebas' -NewPassword 'Clave123*' -ConfirmPassword 'Clave999*'
Assert-Condition -TestName "PasswordReset: Contrasenas diferentes retorna HTTP 400 PASSWORD_MISMATCH" `
    -Condition ($resetMismatch.httpStatus -eq 400 -and $resetMismatch.code -eq 'PASSWORD_MISMATCH')

# 2.5. Invoke-UserPasswordReset: Cuenta inhabilitada NO ejecuta Set-ADAccountPassword y retorna HTTP 422
$setPassCalledOnDisabled = $false
$resetDisabled = Invoke-UserPasswordReset `
    -Username 'henkia.pruebas' `
    -NewPassword 'ClaveSegura2026*' `
    -ConfirmPassword 'ClaveSegura2026*' `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Henkia Pruebas'
            Enabled        = $false
            LockedOut      = $false
        }
    } `
    -SetPasswordCommand { param($u, $sec) $script:setPassCalledOnDisabled = $true }

Assert-Condition -TestName "PasswordReset: Cuenta inhabilitada retorna HTTP 422 y NO cambia la contrasena" `
    -Condition ($resetDisabled.httpStatus -eq 422 -and $resetDisabled.code -eq 'ACCOUNT_DISABLED' -and -not $setPassCalledOnDisabled)

# 2.6. Invoke-UserPasswordReset: Cambio exitoso con ChangePasswordAtLogon = True y UnlockAccount = True
$setPassCalled = $false
$setChangeAtLogonValue = $null
$unlockSimultaneousCalled = $false

$resetSuccess = Invoke-UserPasswordReset `
    -Username 'henkia.pruebas' `
    -NewPassword 'ClaveSegura2026*' `
    -ConfirmPassword 'ClaveSegura2026*' `
    -ChangePasswordAtLogon $true `
    -UnlockAccount $true `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Henkia Pruebas'
            Enabled        = $true
            LockedOut      = $true
        }
    } `
    -SetPasswordCommand { param($u, $sec) $script:setPassCalled = ($u -eq 'henkia.pruebas' -and $sec -is [System.Security.SecureString]) } `
    -SetChangeAtLogonCommand { param($u, $flag) $script:setChangeAtLogonValue = $flag } `
    -UnlockAccountCommand { param($u) $script:unlockSimultaneousCalled = ($u -eq 'henkia.pruebas') }

Assert-Condition -TestName "PasswordReset: Ejecuta Set-ADAccountPassword con SecureString, Set-ADUser y Unlock-ADAccount" `
    -Condition ($resetSuccess.httpStatus -eq 200 -and $resetSuccess.code -eq 'PASSWORD_RESET_SUCCESS' -and $setPassCalled -and ($setChangeAtLogonValue -eq $true) -and $unlockSimultaneousCalled)

Write-Host "=== 3. Pruebas de Controladores API Backend ==="

$mockAuthSession = [PSCustomObject]@{
    authorized = $true
    message    = 'Sesion autorizada.'
}

$mockUnauthSession = [PSCustomObject]@{
    authorized = $false
    message    = 'Acceso denegado: no pertenece al grupo autorizado.'
}

# 3.1. Sesion no autorizada bloquea todos los controladores con HTTP 403
$apiForbiddenUnlock = Invoke-UnlockApiController -SessionInfo $mockUnauthSession -RawBody '{"username":"henkia.pruebas"}'
$apiForbiddenStatus = Invoke-UserStatusApiController -SessionInfo $mockUnauthSession -RawBody '{"username":"henkia.pruebas"}'
$apiForbiddenReset  = Invoke-PasswordResetApiController -SessionInfo $mockUnauthSession -RawBody '{"username":"henkia.pruebas"}'

Assert-Condition -TestName "API: Sesion sin permisos retorna HTTP 403 FORBIDDEN en todos los endpoints" `
    -Condition ($apiForbiddenUnlock.httpStatus -eq 403 -and $apiForbiddenStatus.httpStatus -eq 403 -and $apiForbiddenReset.httpStatus -eq 403)

# 3.2. Cuerpo vacio retorna HTTP 400
$apiEmpty = Invoke-UnlockApiController -SessionInfo $mockAuthSession -RawBody ''
Assert-Condition -TestName "API: Cuerpo vacio retorna HTTP 400 INVALID_PAYLOAD" `
    -Condition ($apiEmpty.httpStatus -eq 400 -and $apiEmpty.body.code -eq 'INVALID_PAYLOAD')

# 3.3. JSON malformado retorna HTTP 400
$apiBadJson = Invoke-UnlockApiController -SessionInfo $mockAuthSession -RawBody '{username: sin_comillas}'
Assert-Condition -TestName "API: JSON invalido retorna HTTP 400 INVALID_JSON" `
    -Condition ($apiBadJson.httpStatus -eq 400 -and $apiBadJson.body.code -eq 'INVALID_JSON')

# 3.4. JSON sin propiedad username retorna HTTP 400
$apiMissingField = Invoke-UnlockApiController -SessionInfo $mockAuthSession -RawBody '{"user":"henkia.pruebas"}'
Assert-Condition -TestName "API: JSON sin campo username retorna HTTP 400 MISSING_USERNAME" `
    -Condition ($apiMissingField.httpStatus -eq 400 -and $apiMissingField.body.code -eq 'MISSING_USERNAME')

# 3.5. Controlador PasswordReset sanitiza username y procesa JSON correctamente
$apiResetOk = Invoke-PasswordResetApiController `
    -SessionInfo $mockAuthSession `
    -RawBody '{"username":"  Henkia.Pruebas  ","newPassword":"Clave123*","confirmPassword":"Clave123*","changePasswordAtLogon":true,"unlockAccount":false}' `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName = $u
            DisplayName    = 'Henkia Pruebas'
            Enabled        = $true
            LockedOut      = $false
        }
    } `
    -SetPasswordCommand { param($u, $sec) } `
    -SetChangeAtLogonCommand { param($u, $flag) } `
    -UnlockAccountCommand { param($u) }

Assert-Condition -TestName "API PasswordReset: Sanitiza espacios/mayusculas y retorna HTTP 200 PASSWORD_RESET_SUCCESS" `
    -Condition ($apiResetOk.httpStatus -eq 200 -and $apiResetOk.body.success -and $apiResetOk.body.user.username -eq 'henkia.pruebas')

Write-Host "=== 3.B. Pruebas Unitarias de Inhabilitacion Masiva (Preview y Execute) ==="

# 3.B.1. CSV con encabezados con espacios al inicio/final y minusculas + delimitador ';'
$csvConEspacios = "  nombre  ; APELLIDO  `r`nhenkia ; pruebas`r`nusuario ; inactivo"
$previewRes = Invoke-BulkDisablePreview -CsvContent $csvConEspacios -SearchUsersCommand {
    param($nom, $ape)
    if ($nom -eq 'henkia' -and $ape -eq 'pruebas') {
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas'
                Name              = 'Henkia Pruebas'
                DisplayName       = 'Henkia Pruebas'
                GivenName         = 'Henkia'
                Surname           = 'Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    } else {
        # Cuenta inhabilitada que debe ser ignorada por el filtro de activos
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas.inactivo'
                Name              = 'Usuario Inactivo'
                DisplayName       = 'Usuario Inactivo'
                GivenName         = 'Usuario'
                Surname           = 'Inactivo'
                Enabled           = $false
                Description       = 'Retirado'
                DistinguishedName = 'CN=Usuario Inactivo,OU=AL_INACTIVOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    }
}

Assert-Condition -TestName "BulkPreview: Tolera encabezados con espacios/minusculas ('  nombre  ; APELLIDO  ') y filtra inactivos" `
    -Condition ($previewRes.httpStatus -eq 200 -and $previewRes.code -eq 'PREVIEW_READY' -and $previewRes.users.Count -eq 1 -and $previewRes.users[0].usuario -eq 'henkia.pruebas' -and $previewRes.unmatchedRows.Count -eq 1)

# 3.B.2. CSV sin columnas requeridas retorna HTTP 400 INVALID_CSV_HEADERS
$previewBadHeaders = Invoke-BulkDisablePreview -CsvContent "CORREO,AREA`r`ntest@aliar.com,TI"
Assert-Condition -TestName "BulkPreview: Rechaza CSV sin columnas NOMBRE y APELLIDO (HTTP 400)" `
    -Condition ($previewBadHeaders.httpStatus -eq 400 -and $previewBadHeaders.code -eq 'INVALID_CSV_HEADERS')

# 3.B.3. BulkExecute - Vacaciones: Solo inhabilita (NO cambia descripcion ni mueve de OU)
$vacDisableCalled = $false
$vacDescCalled = $false
$vacMoveCalled = $false

$execVacaciones = Invoke-BulkDisableExecute `
    -ProcessType 'Vacaciones' `
    -Usernames @('henkia.pruebas') `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName    = $u
            Name              = 'Henkia Pruebas'
            DisplayName       = 'Henkia Pruebas'
            Enabled           = $true
            Description       = 'Arus Itagui - Antioquia'
            DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
        }
    } `
    -DisableAccountCommand { param($u) $script:vacDisableCalled = ($u -eq 'henkia.pruebas') } `
    -SetDescriptionCommand { param($u, $d) $script:vacDescCalled = $true } `
    -MoveObjectCommand { param($dn, $ou) $script:vacMoveCalled = $true }

Assert-Condition -TestName "BulkExecute (Vacaciones): Solo ejecuta Disable-ADAccount sin tocar Description ni OU" `
    -Condition ($execVacaciones.httpStatus -eq 200 -and $execVacaciones.success -and $vacDisableCalled -and (-not $vacDescCalled) -and (-not $vacMoveCalled))

# 3.B.4. BulkExecute - Paz y Salvo: Inhabilita, antepone '(R) ' y mueve a AL_INACTIVOS
$pysDisableCalled = $false
$pysNewDesc = ''
$pysTargetOU = ''

$execPazYSalvo = Invoke-BulkDisableExecute `
    -ProcessType 'Paz y Salvo' `
    -Usernames @('henkia.pruebas') `
    -GetUserCommand {
        param($u)
        return [PSCustomObject]@{
            SamAccountName    = $u
            Name              = 'Henkia Pruebas'
            DisplayName       = 'Henkia Pruebas'
            Enabled           = $true
            Description       = 'Arus Itagui - Antioquia'
            DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
        }
    } `
    -DisableAccountCommand { param($u) $script:pysDisableCalled = ($u -eq 'henkia.pruebas') } `
    -SetDescriptionCommand { param($u, $d) $script:pysNewDesc = $d } `
    -MoveObjectCommand { param($dn, $ou) $script:pysTargetOU = $ou }

Assert-Condition -TestName "BulkExecute (Paz y Salvo): Inhabilita, agrega '(R) ' y mueve a AL_INACTIVOS" `
    -Condition ($execPazYSalvo.httpStatus -eq 200 -and $execPazYSalvo.success -and $pysDisableCalled -and ($pysNewDesc -eq '(R) Arus Itagui - Antioquia') -and ($pysTargetOU -eq 'OU=AL_INACTIVOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'))

# 3.B.5. Controladores API Masivos bloquean sesiones no autorizadas (HTTP 403)
$apiForbiddenPreview = Invoke-BulkPreviewApiController -SessionInfo $mockUnauthSession -RawBody '{"csvContent":"NOMBRE,APELLIDO\nhenkia,pruebas"}'
$apiForbiddenExecute = Invoke-BulkExecuteApiController -SessionInfo $mockUnauthSession -RawBody '{"processType":"Vacaciones","usernames":["henkia.pruebas"]}'
Assert-Condition -TestName "API Masivo: Sesion no autorizada retorna HTTP 403 en preview y execute" `
    -Condition ($apiForbiddenPreview.httpStatus -eq 403 -and $apiForbiddenExecute.httpStatus -eq 403)

# 3.B.6. Normalizacion de Ñ, tildes, dieresis y caracter de reemplazo (U+FFFD)
$normEne = ConvertTo-NormalizedADSearchText -InputText "SANDOVAL ACU$([char]0x00D1)A"
$normTildes = ConvertTo-NormalizedADSearchText -InputText "G$([char]0x00D3)MEZ P$([char]0x00C9)REZ G$([char]0x00DC)$([char]0x00C9)MEZ"
$normCorrupto = ConvertTo-NormalizedADSearchText -InputText "SANDOVAL ACU$([char]0xFFFD)A"

Assert-Condition -TestName "Normalizacion AD: Convierte Ñ->N ('SANDOVAL ACUÑA' -> 'SANDOVAL ACUNA'), quita tildes/dieresis y reemplaza U+FFFD por '*'" `
    -Condition ($normEne -eq 'SANDOVAL ACUNA' -and $normTildes -eq 'GOMEZ PEREZ GUEMEZ' -and $normCorrupto -eq 'SANDOVAL ACU*A')

$csvConTildesYEne = "NOMBRE;APELLIDO`r`nHenki$([char]0x00E1);Pru$([char]0x00E9)bas"
$previewNormalized = Invoke-BulkDisablePreview -CsvContent $csvConTildesYEne -SearchUsersCommand {
    param($nom, $ape)
    if ($nom -eq 'Henkia' -and $ape -eq 'Pruebas') {
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas'
                Name              = 'Henkia Pruebas'
                DisplayName       = 'Henkia Pruebas'
                GivenName         = 'Henkia'
                Surname           = 'Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    }
    return @()
}

Assert-Condition -TestName "BulkPreview: Normaliza tildes y Ñ antes de consultar AD y localiza la cuenta sin diacriticos" `
    -Condition ($previewNormalized.httpStatus -eq 200 -and $previewNormalized.users.Count -eq 1 -and $previewNormalized.users[0].usuario -eq 'henkia.pruebas')

# 3.B.7. CSV complejo de nomina/paz y salvo: encabezados en fila 5, celdas multilinea, columnas duplicadas ('VIATICOS', 'DIAS DE SUSPENSION') y tablas inferiores
$csvComplejoMulticapa = @"
,,,,,,,,
,,,,,,,,
,,1,2,3,4,5,6,7
NOMINA,,,CARTERA,"CONTABILIDAD
(Area Financiera)",,"GESTION HUMANA
(Viaticos)",,
FECHA DE SOLICITUD,FECHA DE TERMINACION,CEDULA,NOMBRE ,APELLIDO,CARGO,VIATICOS,DETALLE DEL CONCEPTO,VIATICOS,DIAS DE SUSPENSION,DIAS DE SUSPENSION
2026-11-13,2026-11-03,0000000000,Henkia,Pruebas,ANALISTA PRUEBAS,0,,0,0,0
,,,,,,,,
,,,,,,,,
PAZ Y SALVO EMPRESARIAL,,,,,,,,
,CEDULA,0000000000,9999999999,8888888888,,,,
,NOMBRE,HENKIA PRUEBAS,OTRO REGISTRO,NO LEER,,,,
"@

$searchedPairsCsvComplejo = @()
$previewComplejo = Invoke-BulkDisablePreview -CsvContent $csvComplejoMulticapa -SearchUsersCommand {
    param($nom, $ape)
    $script:searchedPairsCsvComplejo += "$nom|$ape"
    if ($nom -eq 'Henkia' -and $ape -eq 'Pruebas') {
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas'
                Name              = 'Henkia Pruebas'
                DisplayName       = 'Henkia Pruebas'
                GivenName         = 'Henkia'
                Surname           = 'Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    }
    return @()
}

Assert-Condition -TestName "BulkPreview (CSV multicapa): Localiza encabezados en fila 5, ignora columnas duplicadas ('VIATICOS') y detiene lectura al terminar la tabla" `
    -Condition ($previewComplejo.httpStatus -eq 200 -and $previewComplejo.users.Count -eq 1 -and $searchedPairsCsvComplejo.Count -eq 1 -and $searchedPairsCsvComplejo[0] -eq 'Henkia|Pruebas')

# 3.B.8. Archivo Excel (.xlsx) nativo en memoria con encabezados en fila 5, columnas repetidas y multiples hojas
Add-Type -AssemblyName System.IO.Compression
$xlsxMem = New-Object System.IO.MemoryStream
$xlsxZip = New-Object System.IO.Compression.ZipArchive($xlsxMem, [System.IO.Compression.ZipArchiveMode]::Create, $true)

$ssXmlContent = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="9" uniqueCount="9">
  <si><t>NOMINA</t></si>
  <si><t>FECHA DE SOLICITUD</t></si>
  <si><t>CEDULA</t></si>
  <si><t>NOMBRE </t></si>
  <si><t>APELLIDO</t></si>
  <si><t>VIATICOS</t></si>
  <si><t>Henkia</t></si>
  <si><t>Pruebas</t></si>
  <si><t>PAZ Y SALVO EMPRESARIAL</t></si>
</sst>
'@

$sheet1XmlContent = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c></row>
    <row r="5">
      <c r="A5" t="s"><v>1</v></c>
      <c r="B5" t="s"><v>2</v></c>
      <c r="D5" t="s"><v>3</v></c>
      <c r="E5" t="s"><v>4</v></c>
      <c r="F5" t="s"><v>5</v></c>
      <c r="G5" t="s"><v>5</v></c>
    </row>
    <row r="6">
      <c r="A6"><v>2026-11-13</v></c>
      <c r="B6"><v>0000</v></c>
      <c r="D6" t="s"><v>6</v></c>
      <c r="E6" t="s"><v>7</v></c>
      <c r="F6"><v>0</v></c>
      <c r="G6"><v>0</v></c>
    </row>
    <row r="7"></row>
    <row r="8">
      <c r="A8" t="s"><v>8</v></c>
    </row>
  </sheetData>
</worksheet>
'@

$ssEntryTest = $xlsxZip.CreateEntry('xl/sharedStrings.xml')
$ssWriter = New-Object System.IO.StreamWriter($ssEntryTest.Open(), [System.Text.Encoding]::UTF8)
$ssWriter.Write($ssXmlContent)
$ssWriter.Close()

$sh1EntryTest = $xlsxZip.CreateEntry('xl/worksheets/sheet1.xml')
$sh1Writer = New-Object System.IO.StreamWriter($sh1EntryTest.Open(), [System.Text.Encoding]::UTF8)
$sh1Writer.Write($sheet1XmlContent)
$sh1Writer.Close()

$xlsxZip.Dispose()
$xlsxBase64Test = [Convert]::ToBase64String($xlsxMem.ToArray())
$xlsxMem.Dispose()

$xlsxJsonBody = @{ xlsxBase64 = $xlsxBase64Test } | ConvertTo-Json -Compress
$apiXlsxRes = Invoke-BulkPreviewApiController -SessionInfo $mockAuthSession -RawBody $xlsxJsonBody -SearchUsersCommand {
    param($nom, $ape)
    if ($nom -eq 'Henkia' -and $ape -eq 'Pruebas') {
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas'
                Name              = 'Henkia Pruebas'
                DisplayName       = 'Henkia Pruebas'
                GivenName         = 'Henkia'
                Surname           = 'Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    }
    return @()
}

Assert-Condition -TestName "API BulkPreview (.xlsx): Procesa libro Excel nativo con encabezados en fila 5 y columnas duplicadas, extrayendo 'henkia.pruebas'" `
    -Condition ($apiXlsxRes.httpStatus -eq 200 -and $apiXlsxRes.body.code -eq 'PREVIEW_READY' -and $apiXlsxRes.body.users.Count -eq 1 -and $apiXlsxRes.body.users[0].usuario -eq 'henkia.pruebas')

Write-Host "=== 3.C. Pruebas Estructurales de Interfaz Web (public/index.html) ==="
$indexPath = Join-Path (Join-Path $projectRoot 'public') 'index.html'
$indexRaw = Get-Content -Path $indexPath -Raw -Encoding UTF8

Assert-Condition -TestName "Frontend: Incluye Segmented Control (tabIndividualBtn, tabBulkBtn, viewIndividual, viewBulk)" `
    -Condition ($indexRaw.Contains('id="tabIndividualBtn"') -and $indexRaw.Contains('id="tabBulkBtn"') -and $indexRaw.Contains('id="viewIndividual"') -and $indexRaw.Contains('id="viewBulk"'))

Assert-Condition -TestName "Frontend: Admite archivos .csv y .xlsx (xlsxBase64) y decodificacion ANSI Windows-1252 para Ñ/tildes" `
    -Condition ($indexRaw.Contains('accept=".csv,.xlsx') -and $indexRaw.Contains('xlsxBase64') -and $indexRaw.Contains('windows-1252'))

Assert-Condition -TestName "Frontend: Incluye Modal de Verificacion Masiva con checkboxes desmarcados por defecto (bulkVerifyModal, selectAllUsersCheckbox, executeBulkBtn)" `
    -Condition ($indexRaw.Contains('id="bulkVerifyModal"') -and $indexRaw.Contains('id="selectAllUsersCheckbox"') -and $indexRaw.Contains('id="bulkUsersTableBody"') -and $indexRaw.Contains('id="executeBulkBtn"') -and $indexRaw.Contains('checkbox.checked = false'))

Assert-Condition -TestName "Frontend: Incluye 3ra pestana Vacaciones Programadas (tabVacationsBtn, viewVacations, syncVacationsBtn, tabla y visor de log)" `
    -Condition ($indexRaw.Contains('id="tabVacationsBtn"') -and $indexRaw.Contains('id="viewVacations"') -and $indexRaw.Contains('id="vacationFileInput"') -and $indexRaw.Contains('id="syncVacationsBtn"') -and $indexRaw.Contains('id="vacationScheduleTableBody"') -and $indexRaw.Contains('id="vacationLogContent"'))

Assert-Condition -TestName "Frontend: Incluye Modales de Vacaciones Programadas (verificacion con fechas editables, edicion y cancelacion) y rutas /api/vacaciones/*" `
    -Condition ($indexRaw.Contains('id="vacationVerifyModal"') -and $indexRaw.Contains('id="vacationEditModal"') -and $indexRaw.Contains('id="vacationCancelModal"') -and $indexRaw.Contains('/api/vacaciones/preview') -and $indexRaw.Contains('/api/vacaciones/schedule') -and $indexRaw.Contains('/api/vacaciones/sync') -and $indexRaw.Contains('/api/vacaciones/update') -and $indexRaw.Contains('/api/vacaciones/cancel'))

Write-Host "=== 3.D. Pruebas Unitarias de Vacaciones Programadas (Motor y Estados) ==="

# 3.D.1. Normalizacion estricta de fechas latinas d/M/yyyy, ISO y serial Excel a YYYY-MM-DD
$dLat1 = ConvertTo-IsoDateString -RawDate '9/11/2026'
$dLat2 = ConvertTo-IsoDateString -RawDate '1/12/2026'
$dIso  = ConvertTo-IsoDateString -RawDate '2026-11-24'
$dXlsx = ConvertTo-IsoDateString -RawDate '46335'
$dReac = Get-VacationReactivationDate -FechaFinIso '2026-12-01'

Assert-Condition -TestName "Vacaciones Fechas: Convierte '9/11/2026'->'2026-11-09', '1/12/2026'->'2026-12-01', serial Excel '46335'->'2026-11-09' y reactivacion +1 dia" `
    -Condition ($dLat1 -eq '2026-11-09' -and $dLat2 -eq '2026-12-01' -and $dIso -eq '2026-11-24' -and $dXlsx -eq '2026-11-09' -and $dReac -eq '2026-12-02')

# 3.D.2. Encabezados con saltos de linea ("FECHA INICIO\nDISFRUTE") y busqueda en cascada para nombres compuestos
$csvVacMultilinea = @"
IDENTIDAD;NOMBRE;APELLIDO;CARGO;CENTRO COSTO;"FECHA INICIO
DISFRUTE";"FECHA FIN
DISFRUTE"
9999999;HENKIA SEGUNDO;PRUEBAS DOS;ANALISTA;TI;9/11/2026;1/12/2026
"@

$vacCascadeLevels = @()
$vacPreviewRes = Invoke-VacationPreview -CsvContent $csvVacMultilinea -SearchUsersCommand {
    param($nom, $ape, $nivel)
    $script:vacCascadeLevels += "$nivel|$nom|$ape"
    # Simular que Nivel1 (nombre compuesto completo) no encuentra, pero Nivel2 (primer nombre + primer apellido) si encuentra
    if ($nivel -eq 'Nivel2' -and $nom -eq 'HENKIA' -and $ape -eq 'PRUEBAS') {
        return @(
            [PSCustomObject]@{
                SamAccountName    = 'henkia.pruebas'
                Name              = 'Henkia Pruebas'
                DisplayName       = 'Henkia Pruebas'
                GivenName         = 'Henkia'
                Surname           = 'Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        )
    }
    return @()
}

Assert-Condition -TestName "Vacaciones Preview: Limpia encabezados multilinea, normaliza fechas latinas y aplica busqueda en cascada (Nivel2 compuesto)" `
    -Condition ($vacPreviewRes.httpStatus -eq 200 -and $vacPreviewRes.items.Count -eq 1 -and $vacPreviewRes.items[0].fechaInicio -eq '2026-11-09' -and $vacPreviewRes.items[0].fechaFin -eq '2026-12-01' -and $vacPreviewRes.items[0].fechaReactivacion -eq '2026-12-02' -and $vacPreviewRes.items[0].matchLevel -eq 'Nivel2' -and $vacPreviewRes.items[0].candidates[0].samAccountName -eq 'henkia.pruebas')

# 3.D.3. Persistencia JSON, prevencion de duplicados y maquina de estados completa
$tmpVacDir = Join-Path $env:TEMP ("vacaciones_test_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -Path $tmpVacDir -ItemType Directory -Force | Out-Null
$tmpStorePath = Join-Path $tmpVacDir 'vacaciones.json'
$tmpLogPath = Join-Path $tmpVacDir 'vacaciones.log'

try {
    # Programar 2 registros: uno vigente y uno con fecha ya vencida
    $addRes1 = Add-VacationScheduleEntries -StorePath $tmpStorePath -LogPath $tmpLogPath -EntriesToAdd @(
        [PSCustomObject]@{ samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-11-20'; fechaFin = '2026-11-25' },
        [PSCustomObject]@{ samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-10-01'; fechaFin = '2026-10-10' }
    )
    # Intentar duplicar exactamente el primero
    $addDup = Add-VacationScheduleEntries -StorePath $tmpStorePath -LogPath $tmpLogPath -EntriesToAdd @(
        [PSCustomObject]@{ samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-11-20'; fechaFin = '2026-11-25' }
    )

    Assert-Condition -TestName "Vacaciones Store: Guarda registros en JSON con fechaReactivacion=+1 dia y bloquea duplicados activos" `
        -Condition ($addRes1.addedCount -eq 2 -and $addRes1.addedEntries[0].fechaReactivacion -eq '2026-11-26' -and $addDup.addedCount -eq 0 -and $addDup.duplicateCount -eq 1)

    # Barrido Dia 2026-11-24: registro vencido (Oct) -> OmitidoPorFechaVencida; registro vigente (20-25 Nov) -> Disable-ADAccount y EnVacaciones
    $mockDisabledUsers = @()
    $mockEnabledUsers = @()
    $syncDay1 = Invoke-VacationScheduleSync `
        -StorePath $tmpStorePath `
        -LogPath $tmpLogPath `
        -ReferenceDate ([DateTime]::ParseExact('2026-11-24', 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) `
        -Origin 'TestUnitario' `
        -GetUserCommand {
            param($u)
            return [PSCustomObject]@{
                SamAccountName    = $u
                DisplayName       = 'Henkia Pruebas'
                Enabled           = $true
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        } `
        -DisableAccountCommand { param($u) $script:mockDisabledUsers += $u } `
        -EnableAccountCommand { param($u) $script:mockEnabledUsers += $u }

    $storeAfterDay1 = Get-VacationScheduleStore -StorePath $tmpStorePath
    $stVigente = ($storeAfterDay1 | Where-Object { $_.fechaInicio -eq '2026-11-20' }).estado
    $stVencido = ($storeAfterDay1 | Where-Object { $_.fechaInicio -eq '2026-10-01' }).estado

    Assert-Condition -TestName "Vacaciones Sync (En rango y fecha vencida): Inhabilita vigente (->EnVacaciones) y omite vencido (->OmitidoPorFechaVencida)" `
        -Condition ($syncDay1.disabledCount -eq 1 -and $syncDay1.skippedExpiredCount -eq 1 -and $stVigente -eq 'EnVacaciones' -and $stVencido -eq 'OmitidoPorFechaVencida' -and $mockDisabledUsers.Count -eq 1 -and $mockEnabledUsers.Count -eq 0)

    # Barrido Dia 2026-11-26 (fechaFin + 1 dia): Reactiva cuenta normal (->Finalizado)
    $syncDay2 = Invoke-VacationScheduleSync `
        -StorePath $tmpStorePath `
        -LogPath $tmpLogPath `
        -ReferenceDate ([DateTime]::ParseExact('2026-11-26', 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) `
        -Origin 'TestUnitario' `
        -GetUserCommand {
            param($u)
            return [PSCustomObject]@{
                SamAccountName    = $u
                DisplayName       = 'Henkia Pruebas'
                Enabled           = $false
                Description       = 'Arus Itagui - Antioquia'
                DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
            }
        } `
        -DisableAccountCommand { param($u) } `
        -EnableAccountCommand { param($u) $script:mockEnabledUsers += $u }

    $storeAfterDay2 = Get-VacationScheduleStore -StorePath $tmpStorePath
    $stFinalizado = ($storeAfterDay2 | Where-Object { $_.fechaInicio -eq '2026-11-20' }).estado

    Assert-Condition -TestName "Vacaciones Sync (Reactivacion fechaFin + 1 dia): Ejecuta Enable-ADAccount y cambia estado a Finalizado" `
        -Condition ($syncDay2.enabledCount -eq 1 -and $stFinalizado -eq 'Finalizado' -and $mockEnabledUsers.Count -eq 1)

    # Salvaguarda Critica Anti-Retirados: Probar bloqueo por prefijo '(R)' y bloqueo por OU AL_INACTIVOS
    $tmpStoreRetiro = Join-Path $tmpVacDir 'vacaciones_retiro.json'
    Save-VacationScheduleStore -StorePath $tmpStoreRetiro -Entries @(
        [PSCustomObject]@{ id = 'ret01'; samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-11-01'; fechaFin = '2026-11-10'; fechaReactivacion = '2026-11-11'; estado = 'EnVacaciones'; ultimaAccion = 'EnVacaciones'; fechaCreacion = '2026-11-01'; fechaActualizacion = '2026-11-01' },
        [PSCustomObject]@{ id = 'ret02'; samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-11-02'; fechaFin = '2026-11-10'; fechaReactivacion = '2026-11-11'; estado = 'EnVacaciones'; ultimaAccion = 'EnVacaciones'; fechaCreacion = '2026-11-02'; fechaActualizacion = '2026-11-02' }
    )

    $enableCalledOnRetired = $false
    $callIdx = 0
    $syncRetiro = Invoke-VacationScheduleSync `
        -StorePath $tmpStoreRetiro `
        -LogPath $tmpLogPath `
        -ReferenceDate ([DateTime]::ParseExact('2026-11-11', 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) `
        -Origin 'TestSalvaguarda' `
        -GetUserCommand {
            param($u)
            $script:callIdx++
            if ($script:callIdx -eq 1) {
                # Caso 1: Descripcion inicia con (R)
                return [PSCustomObject]@{ SamAccountName = $u; DisplayName = 'Henkia Pruebas'; Enabled = $false; Description = '(R) Arus Itagui - Antioquia'; DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co' }
            } else {
                # Caso 2: Cuenta movida a OU AL_INACTIVOS
                return [PSCustomObject]@{ SamAccountName = $u; DisplayName = 'Henkia Pruebas'; Enabled = $false; Description = 'Arus Itagui - Antioquia'; DistinguishedName = 'CN=Henkia Pruebas,OU=AL_INACTIVOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co' }
            }
        } `
        -DisableAccountCommand { param($u) } `
        -EnableAccountCommand { param($u) $script:enableCalledOnRetired = $true }

    $storeAfterRetiro = Get-VacationScheduleStore -StorePath $tmpStoreRetiro
    $allBlocked = (@($storeAfterRetiro | Where-Object { $_.estado -eq 'BloqueadoPorRetiro' }).Count -eq 2)

    Assert-Condition -TestName "Vacaciones Salvaguarda Anti-Retirados: ABORTA Enable-ADAccount si tiene '(R)' o esta en AL_INACTIVOS (->BloqueadoPorRetiro)" `
        -Condition ((-not $enableCalledOnRetired) -and $syncRetiro.blockedByRetirementCount -eq 2 -and $allBlocked -and $syncRetiro.alerts.Count -eq 2)

    # Cancelacion estando EnVacaciones reactiva inmediatamente la cuenta (si no es retirado)
    $tmpStoreCancel = Join-Path $tmpVacDir 'vacaciones_cancel.json'
    Save-VacationScheduleStore -StorePath $tmpStoreCancel -Entries @(
        [PSCustomObject]@{ id = 'can01'; samAccountName = 'henkia.pruebas'; nombreCompleto = 'Henkia Pruebas'; fechaInicio = '2026-11-20'; fechaFin = '2026-11-30'; fechaReactivacion = '2026-12-01'; estado = 'EnVacaciones'; ultimaAccion = 'EnVacaciones'; fechaCreacion = '2026-11-20'; fechaActualizacion = '2026-11-20' }
    )
    $reactivatedOnCancel = $false
    $cancelRes = Cancel-VacationScheduleEntry `
        -EntryId 'can01' `
        -StorePath $tmpStoreCancel `
        -LogPath $tmpLogPath `
        -GetUserCommand {
            param($u)
            return [PSCustomObject]@{ SamAccountName = $u; DisplayName = 'Henkia Pruebas'; Enabled = $false; Description = 'Arus Itagui - Antioquia'; DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co' }
        } `
        -EnableAccountCommand { param($u) $script:reactivatedOnCancel = ($u -eq 'henkia.pruebas') }

    Assert-Condition -TestName "Vacaciones Cancelar (EnVacaciones): Reactiva cuenta inmediatamente en AD y marca estado Cancelado" `
        -Condition ($cancelRes.httpStatus -eq 200 -and $cancelRes.code -eq 'VACATION_CANCELLED_REACTIVATED' -and $reactivatedOnCancel -and $cancelRes.entry.estado -eq 'Cancelado')

    # 3.D.4. Controladores API /api/vacaciones/* (HTTP 403 no autorizado, schedule con barrido inmediato, list, update, cancel, sync)
    $vacForb1 = Invoke-VacationPreviewApiController -SessionInfo $mockUnauthSession -RawBody '{"csvContent":"a"}'
    $vacForb2 = Invoke-VacationListApiController -SessionInfo $mockUnauthSession -StorePath $tmpStorePath -LogPath $tmpLogPath
    $vacForb3 = Invoke-VacationScheduleApiController -SessionInfo $mockUnauthSession -RawBody '{"entries":[]}' -StorePath $tmpStorePath -LogPath $tmpLogPath
    $vacForb4 = Invoke-VacationUpdateApiController -SessionInfo $mockUnauthSession -RawBody '{}' -StorePath $tmpStorePath -LogPath $tmpLogPath
    $vacForb5 = Invoke-VacationCancelApiController -SessionInfo $mockUnauthSession -RawBody '{}' -StorePath $tmpStorePath -LogPath $tmpLogPath
    $vacForb6 = Invoke-VacationSyncApiController -SessionInfo $mockUnauthSession -RawBody '{}' -StorePath $tmpStorePath -LogPath $tmpLogPath

    Assert-Condition -TestName "API Vacaciones: Sesion no autorizada retorna HTTP 403 en los 6 controladores" `
        -Condition ($vacForb1.httpStatus -eq 403 -and $vacForb2.httpStatus -eq 403 -and $vacForb3.httpStatus -eq 403 -and $vacForb4.httpStatus -eq 403 -and $vacForb5.httpStatus -eq 403 -and $vacForb6.httpStatus -eq 403)

    $tmpStoreApi = Join-Path $tmpVacDir 'vacaciones_api.json'
    $tmpLogApi = Join-Path $tmpVacDir 'vacaciones_api.log'
    $apiDisabledNow = $false
    $apiSchedPayload = '{"entries":[{"samAccountName":"henkia.pruebas","nombreCompleto":"Henkia Pruebas","fechaInicio":"2026-11-24","fechaFin":"2026-11-28"}]}'
    $apiSchedRes = Invoke-VacationScheduleApiController `
        -SessionInfo $mockAuthSession `
        -RawBody $apiSchedPayload `
        -StorePath $tmpStoreApi `
        -LogPath $tmpLogApi `
        -ReferenceDate ([DateTime]::ParseExact('2026-11-24', 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) `
        -GetUserCommand {
            param($u)
            return [PSCustomObject]@{ SamAccountName = $u; DisplayName = 'Henkia Pruebas'; Enabled = $true; Description = 'Arus Itagui - Antioquia'; DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co' }
        } `
        -DisableAccountCommand { param($u) $script:apiDisabledNow = ($u -eq 'henkia.pruebas') } `
        -EnableAccountCommand { param($u) }

    $apiListRes = Invoke-VacationListApiController -SessionInfo $mockAuthSession -StorePath $tmpStoreApi -LogPath $tmpLogApi -AutoSyncDueEntries $false
    $createdId = $apiListRes.body.entries[0].id
    $serializedListJson = $apiListRes.body | ConvertTo-Json -Depth 8 -Compress

    Assert-Condition -TestName "API Vacaciones Schedule + List: Guarda en JSON, ejecuta barrido inmediato (->EnVacaciones) y serializa JSON limpio" `
        -Condition ($apiSchedRes.httpStatus -eq 200 -and $apiDisabledNow -and $apiListRes.httpStatus -eq 200 -and $apiListRes.body.entries.Count -eq 1 -and $apiListRes.body.entries[0].estado -eq 'EnVacaciones' -and $apiListRes.body.logLines.Count -ge 1 -and $serializedListJson.Length -lt 10000)

    $apiReactivatedOnEdit = $false
    $apiUpdateBody = "{`"id`":`"$createdId`",`"fechaInicio`":`"2026-11-20`",`"fechaFin`":`"2026-11-23`"}"
    $apiUpdateRes = Invoke-VacationUpdateApiController `
        -SessionInfo $mockAuthSession `
        -RawBody $apiUpdateBody `
        -StorePath $tmpStoreApi `
        -LogPath $tmpLogApi `
        -ReferenceDate ([DateTime]::ParseExact('2026-11-24', 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) `
        -GetUserCommand {
            param($u)
            return [PSCustomObject]@{ SamAccountName = $u; DisplayName = 'Henkia Pruebas'; Enabled = $false; Description = 'Arus Itagui - Antioquia'; DistinguishedName = 'CN=Henkia Pruebas,OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co' }
        } `
        -DisableAccountCommand { param($u) } `
        -EnableAccountCommand { param($u) $script:apiReactivatedOnEdit = ($u -eq 'henkia.pruebas') }

    Assert-Condition -TestName "API Vacaciones Update: Al recortar fechaFin al pasado estando EnVacaciones, reactiva cuenta en AD y pasa a Finalizado" `
        -Condition ($apiUpdateRes.httpStatus -eq 200 -and $apiReactivatedOnEdit -and $apiUpdateRes.body.entry.estado -eq 'Finalizado')

    # 3.D.5. Validacion de sintaxis PowerShell de server.ps1, Procesar-Vacaciones.ps1 e Instalar-TareaVacaciones.ps1
    $syntaxOk = $true
    foreach ($scriptRel in @('scripts\server.ps1', 'scripts\Procesar-Vacaciones.ps1', 'scripts\Instalar-TareaVacaciones.ps1')) {
        $fullScr = Join-Path $projectRoot $scriptRel
        $parseErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($fullScr, [ref]$null, [ref]$parseErrors)
        if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
            $syntaxOk = $false
        }
    }
    $installerRaw = Get-Content -Path (Join-Path $projectRoot 'scripts\Instalar-TareaVacaciones.ps1') -Raw -Encoding UTF8
    Assert-Condition -TestName "Scripts Vacaciones: Sintaxis valida y configuracion 00:05 + Interactive + StartWhenAvailable + WindowStyle Hidden" `
        -Condition ($syntaxOk -and $installerRaw.Contains('00:05') -and $installerRaw.Contains('Interactive') -and $installerRaw.Contains('StartWhenAvailable') -and $installerRaw.Contains('-WindowStyle Hidden'))
} finally {
    if (Test-Path -Path $tmpVacDir) {
        Remove-Item -Path $tmpVacDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($IncludeLiveHttpTests) {
    Write-Host "=== 4. Pruebas Integrales E2E en Vivo (EXCLUSIVAMENTE cuenta 'henkia.pruebas') ==="
    Initialize-ADModule
    $targetTestAccount = 'henkia.pruebas'
    $originalOU = 'OU=AL_EXTERNOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
    $inactiveOU = 'OU=AL_INACTIVOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'
    $originalDescription = 'Arus Itagui - Antioquia'

    function Restore-HenkiaPruebasState {
        try {
            Enable-ADAccount -Identity $targetTestAccount -ErrorAction SilentlyContinue
            Unlock-ADAccount -Identity $targetTestAccount -ErrorAction SilentlyContinue
            Set-ADUser -Identity $targetTestAccount -Description $originalDescription -ErrorAction SilentlyContinue
            $currentAdObj = Get-ADUser -Identity $targetTestAccount -Properties DistinguishedName -ErrorAction Stop
            $currentParentOU = $currentAdObj.DistinguishedName -replace '^CN=[^,]+,', ''
            if ($currentParentOU -ne $originalOU) {
                Move-ADObject -Identity $currentAdObj.DistinguishedName -TargetPath $originalOU -ErrorAction Stop
            }
        } catch {
            Write-Host "[ADVERTENCIA] Error al restaurar '$targetTestAccount': $($_.Exception.Message)"
        }
    }

    # Garantizar estado inicial limpio de henkia.pruebas antes de iniciar las pruebas en vivo
    Restore-HenkiaPruebasState

    # Crear store y log temporales para NO contaminar data/vacaciones.json de produccion
    $liveVacDir = Join-Path $env:TEMP ("vacaciones_live_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -Path $liveVacDir -ItemType Directory -Force | Out-Null
    $liveVacStore = Join-Path $liveVacDir 'vacaciones.json'
    $liveVacLog = Join-Path $liveVacDir 'vacaciones.log'

    Add-Type -AssemblyName System.Net.Http
    $httpClient = New-Object System.Net.Http.HttpClient
    $testPort = 8085
    $serverArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$serverScriptPath`" -Port $testPort -MaxRequests 15 -VacationsStorePath `"$liveVacStore`" -VacationsLogPath `"$liveVacLog`""
    $proc = Start-Process powershell.exe -ArgumentList $serverArgs -NoNewWindow -PassThru
    Start-Sleep -Milliseconds 1500

    try {
        # 4.1. GET / (Entrega de Frontend index.html con los 3 modulos)
        $resIndex = $httpClient.GetAsync("http://localhost:$testPort/").Result
        $htmlContent = $resIndex.Content.ReadAsStringAsync().Result
        Assert-Condition -TestName "E2E Live: GET / entrega interfaz public/index.html con los 3 modulos (HTTP 200)" `
            -Condition ([int]$resIndex.StatusCode -eq 200 -and $htmlContent.Contains('/api/user-status') -and $htmlContent.Contains('/api/masivo/preview') -and $htmlContent.Contains('/api/vacaciones/sync'))

        # 4.2. GET /api/session
        $resSession = $httpClient.GetAsync("http://localhost:$testPort/api/session").Result
        $sessionJson = $resSession.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        Assert-Condition -TestName "E2E Live: GET /api/session autentica sesion de Windows en AD (HTTP 200)" `
            -Condition ([int]$resSession.StatusCode -eq 200 -and $sessionJson.authorized -eq $true)

        # 4.3. POST /api/user-status para 'henkia.pruebas' -> HTTP 200 USER_VALID
        $contentStatus = New-Object System.Net.Http.StringContent('{"username":"henkia.pruebas"}', [System.Text.Encoding]::UTF8, 'application/json')
        $resStatus = $httpClient.PostAsync("http://localhost:$testPort/api/user-status", $contentStatus).Result
        $bodyStatus = $resStatus.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        Assert-Condition -TestName "E2E Live: POST /api/user-status valida cuenta 'henkia.pruebas' habilitada (HTTP 200)" `
            -Condition ([int]$resStatus.StatusCode -eq 200 -and $bodyStatus.code -eq 'USER_VALID' -and $bodyStatus.user.username -eq 'henkia.pruebas' -and $bodyStatus.user.enabled -eq $true) `
            -FailureMessage "Respuesta recibida: $($bodyStatus | ConvertTo-Json -Compress)"

        # 4.4. POST /api/reset-password para 'henkia.pruebas' con ChangePasswordAtLogon=true y UnlockAccount=true
        $resetPayloadObj = @{
            username              = 'henkia.pruebas'
            newPassword           = $LiveTestPassword
            confirmPassword       = $LiveTestPassword
            changePasswordAtLogon = $true
            unlockAccount         = $true
        } | ConvertTo-Json -Compress
        $contentReset = New-Object System.Net.Http.StringContent($resetPayloadObj, [System.Text.Encoding]::UTF8, 'application/json')
        $resReset = $httpClient.PostAsync("http://localhost:$testPort/api/reset-password", $contentReset).Result
        $bodyReset = $resReset.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        Assert-Condition -TestName "E2E Live: POST /api/reset-password en 'henkia.pruebas' cambia clave, fuerza cambio al iniciar sesion y desbloquea (HTTP 200)" `
            -Condition ([int]$resReset.StatusCode -eq 200 -and $bodyReset.code -eq 'PASSWORD_RESET_SUCCESS' -and $bodyReset.success -eq $true) `
            -FailureMessage "Respuesta recibida: $($bodyReset | ConvertTo-Json -Compress)"

        # 4.5. Verificar directamente en AD que 'henkia.pruebas' quedo con PasswordExpired=True (ChangePasswordAtLogon) y LockedOut=False
        $adVerify = Get-ADUser -Identity 'henkia.pruebas' -Properties PasswordExpired, LockedOut, Enabled
        Assert-Condition -TestName "E2E Live: Verificacion AD confirma que 'henkia.pruebas' tiene ChangePasswordAtLogon activo y cuenta desbloqueada" `
            -Condition ($adVerify.Enabled -eq $true -and $adVerify.LockedOut -eq $false -and $adVerify.PasswordExpired -eq $true)

        # 4.6. POST /api/unlock sobre 'henkia.pruebas' (ya desbloqueada)
        $contentUnlock = New-Object System.Net.Http.StringContent('{"username":"henkia.pruebas"}', [System.Text.Encoding]::UTF8, 'application/json')
        $resUnlock = $httpClient.PostAsync("http://localhost:$testPort/api/unlock", $contentUnlock).Result
        $bodyUnlock = $resUnlock.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        Assert-Condition -TestName "E2E Live: POST /api/unlock sobre 'henkia.pruebas' responde correctamente (HTTP 422 ACCOUNT_NOT_LOCKED)" `
            -Condition ([int]$resUnlock.StatusCode -eq 422 -and $bodyUnlock.code -eq 'ACCOUNT_NOT_LOCKED')

        # 4.7. POST /api/masivo/preview con encabezados con espacios y minusculas (" nombre , APELLIDO \nhenkia,pruebas")
        $previewPayloadObj = @{
            csvContent = " nombre , APELLIDO `r`nhenkia,pruebas"
        } | ConvertTo-Json -Compress
        $contentPreview = New-Object System.Net.Http.StringContent($previewPayloadObj, [System.Text.Encoding]::UTF8, 'application/json')
        $resPreview = $httpClient.PostAsync("http://localhost:$testPort/api/masivo/preview", $contentPreview).Result
        $bodyPreview = $resPreview.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $previewUsers = @($bodyPreview.users)
        Assert-Condition -TestName "E2E Live: POST /api/masivo/preview localiza 'henkia.pruebas' con encabezados con espacios (HTTP 200)" `
            -Condition ([int]$resPreview.StatusCode -eq 200 -and $bodyPreview.code -eq 'PREVIEW_READY' -and $previewUsers.Count -ge 1 -and ($previewUsers[0].usuario -eq 'henkia.pruebas')) `
            -FailureMessage "Respuesta recibida: $($bodyPreview | ConvertTo-Json -Compress)"

        # 4.8. POST /api/masivo/execute (Vacaciones) exclusivamente sobre 'henkia.pruebas'
        $vacPayloadObj = @{
            processType = 'Vacaciones'
            usernames   = @('henkia.pruebas')
        } | ConvertTo-Json -Compress
        $contentVac = New-Object System.Net.Http.StringContent($vacPayloadObj, [System.Text.Encoding]::UTF8, 'application/json')
        $resVac = $httpClient.PostAsync("http://localhost:$testPort/api/masivo/execute", $contentVac).Result
        $bodyVac = $resVac.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $adAfterVac = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled, Description, DistinguishedName
        $ouAfterVac = $adAfterVac.DistinguishedName -replace '^CN=[^,]+,', ''
        Assert-Condition -TestName "E2E Live: POST /api/masivo/execute (Vacaciones) inhabilita 'henkia.pruebas' sin alterar Description ni OU" `
            -Condition ([int]$resVac.StatusCode -eq 200 -and $bodyVac.success -eq $true -and $adAfterVac.Enabled -eq $false -and $adAfterVac.Description -eq $originalDescription -and $ouAfterVac -eq $originalOU) `
            -FailureMessage "Respuesta Vacaciones: $($bodyVac | ConvertTo-Json -Compress) | AD Enabled=$($adAfterVac.Enabled), Desc=$($adAfterVac.Description), OU=$ouAfterVac"

        # Rehabilitar 'henkia.pruebas' para probar el flujo completo de Paz y Salvo
        Enable-ADAccount -Identity 'henkia.pruebas' -ErrorAction Stop

        # 4.9. POST /api/masivo/execute (Paz y Salvo) exclusivamente sobre 'henkia.pruebas'
        $pysPayloadObj = @{
            processType = 'Paz y Salvo'
            usernames   = @('henkia.pruebas')
        } | ConvertTo-Json -Compress
        $contentPys = New-Object System.Net.Http.StringContent($pysPayloadObj, [System.Text.Encoding]::UTF8, 'application/json')
        $resPys = $httpClient.PostAsync("http://localhost:$testPort/api/masivo/execute", $contentPys).Result
        $bodyPys = $resPys.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $adAfterPys = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled, Description, DistinguishedName
        $ouAfterPys = $adAfterPys.DistinguishedName -replace '^CN=[^,]+,', ''
        Assert-Condition -TestName "E2E Live: POST /api/masivo/execute (Paz y Salvo) inhabilita 'henkia.pruebas', antepone '(R) ' y mueve a AL_INACTIVOS" `
            -Condition ([int]$resPys.StatusCode -eq 200 -and $bodyPys.success -eq $true -and $adAfterPys.Enabled -eq $false -and $adAfterPys.Description -eq "(R) $originalDescription" -and $ouAfterPys -eq $inactiveOU) `
            -FailureMessage "Respuesta Paz y Salvo: $($bodyPys | ConvertTo-Json -Compress) | AD Enabled=$($adAfterPys.Enabled), Desc=$($adAfterPys.Description), OU=$ouAfterPys"

        # Restaurar 'henkia.pruebas' antes de las pruebas en vivo del Modulo 3 (Vacaciones Programadas)
        Restore-HenkiaPruebasState

        $todayLive = (Get-Date).Date
        $iniLiveIso = $todayLive.AddDays(-1).ToString('yyyy-MM-dd')
        $finLiveIso = $todayLive.AddDays(2).ToString('yyyy-MM-dd')
        $reacLiveIso = $todayLive.AddDays(3).ToString('yyyy-MM-dd')
        $iniLatin = $todayLive.AddDays(-1).ToString('d/M/yyyy')
        $finLatin = $todayLive.AddDays(2).ToString('d/M/yyyy')

        # 4.10. POST /api/vacaciones/preview con encabezados multilinea y fechas latinas d/M/yyyy sobre 'henkia.pruebas'
        $vacPreviewCsv = "IDENTIDAD;NOMBRE;APELLIDO;`"FECHA INICIO`nDISFRUTE`";`"FECHA FIN`nDISFRUTE`"`r`n00000;Henkia;Pruebas;$iniLatin;$finLatin"
        $vacPrevPayload = @{ csvContent = $vacPreviewCsv } | ConvertTo-Json -Compress
        $contentVacPrev = New-Object System.Net.Http.StringContent($vacPrevPayload, [System.Text.Encoding]::UTF8, 'application/json')
        $resVacPrev = $httpClient.PostAsync("http://localhost:$testPort/api/vacaciones/preview", $contentVacPrev).Result
        $bodyVacPrev = $resVacPrev.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $prevItems = @($bodyVacPrev.items)
        Assert-Condition -TestName "E2E Live: POST /api/vacaciones/preview limpia encabezados multilinea/fechas latinas y localiza 'henkia.pruebas'" `
            -Condition ([int]$resVacPrev.StatusCode -eq 200 -and $bodyVacPrev.code -eq 'VACATION_PREVIEW_READY' -and $prevItems.Count -eq 1 -and $prevItems[0].fechaInicio -eq $iniLiveIso -and $prevItems[0].fechaFin -eq $finLiveIso -and (@($prevItems[0].candidates)[0].samAccountName -eq 'henkia.pruebas')) `
            -FailureMessage "Respuesta VacPreview: $($bodyVacPrev | ConvertTo-Json -Compress)"

        # 4.11. POST /api/vacaciones/schedule (rango vigente hoy) -> barrido inmediato inhabilita 'henkia.pruebas' en AD (->EnVacaciones)
        $schedPayload1 = @{
            entries = @(
                @{
                    samAccountName = 'henkia.pruebas'
                    nombreCompleto = 'Henkia Pruebas'
                    fechaInicio    = $iniLiveIso
                    fechaFin       = $finLiveIso
                }
            )
        } | ConvertTo-Json -Depth 4 -Compress
        $contentSched1 = New-Object System.Net.Http.StringContent($schedPayload1, [System.Text.Encoding]::UTF8, 'application/json')
        $resSched1 = $httpClient.PostAsync("http://localhost:$testPort/api/vacaciones/schedule", $contentSched1).Result
        $bodySched1 = $resSched1.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $adAfterVacSched = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled, Description, DistinguishedName
        Assert-Condition -TestName "E2E Live: POST /api/vacaciones/schedule inhabilita 'henkia.pruebas' en AD dentro de rango (->EnVacaciones)" `
            -Condition ([int]$resSched1.StatusCode -eq 200 -and $bodySched1.success -eq $true -and $adAfterVacSched.Enabled -eq $false -and (@($bodySched1.entries)[0].estado -eq 'EnVacaciones')) `
            -FailureMessage "Respuesta VacSchedule: $($bodySched1 | ConvertTo-Json -Compress) | AD Enabled=$($adAfterVacSched.Enabled)"

        # 4.12. POST /api/vacaciones/sync con fechaReactivacion (fechaFin + 1 dia) -> reactiva 'henkia.pruebas' en AD (->Finalizado)
        $syncPayloadReac = @{ referenceDate = $reacLiveIso } | ConvertTo-Json -Compress
        $contentSyncReac = New-Object System.Net.Http.StringContent($syncPayloadReac, [System.Text.Encoding]::UTF8, 'application/json')
        $resSyncReac = $httpClient.PostAsync("http://localhost:$testPort/api/vacaciones/sync", $contentSyncReac).Result
        $bodySyncReac = $resSyncReac.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $adAfterVacReac = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled
        Assert-Condition -TestName "E2E Live: POST /api/vacaciones/sync a fechaFin+1 dia reactiva 'henkia.pruebas' en AD (->Finalizado)" `
            -Condition ([int]$resSyncReac.StatusCode -eq 200 -and $bodySyncReac.enabledCount -eq 1 -and $adAfterVacReac.Enabled -eq $true -and (@($bodySyncReac.entries)[0].estado -eq 'Finalizado')) `
            -FailureMessage "Respuesta VacSync Reac: $($bodySyncReac | ConvertTo-Json -Compress) | AD Enabled=$($adAfterVacReac.Enabled)"

        # 4.13. Salvaguarda Critica Anti-Retirados en Vivo: programar vacaciones -> retirar por Paz y Salvo -> intentar reactivar -> ABORTA (BloqueadoPorRetiro)
        $iniLive2 = $todayLive.ToString('yyyy-MM-dd')
        $finLive2 = $todayLive.AddDays(1).ToString('yyyy-MM-dd')
        $reacLive2 = $todayLive.AddDays(2).ToString('yyyy-MM-dd')
        $schedPayload2 = @{
            entries = @(
                @{
                    samAccountName = 'henkia.pruebas'
                    nombreCompleto = 'Henkia Pruebas'
                    fechaInicio    = $iniLive2
                    fechaFin       = $finLive2
                }
            )
        } | ConvertTo-Json -Depth 4 -Compress
        $contentSched2 = New-Object System.Net.Http.StringContent($schedPayload2, [System.Text.Encoding]::UTF8, 'application/json')
        $null = $httpClient.PostAsync("http://localhost:$testPort/api/vacaciones/schedule", $contentSched2).Result

        # Retirar a 'henkia.pruebas' via Paz y Salvo (le pone '(R) ' y mueve a AL_INACTIVOS)
        $contentPysRet = New-Object System.Net.Http.StringContent($pysPayloadObj, [System.Text.Encoding]::UTF8, 'application/json')
        $null = $httpClient.PostAsync("http://localhost:$testPort/api/masivo/execute", $contentPysRet).Result

        # Disparar sync en fechaReactivacion: DEBE abortar la reactivacion
        $syncPayloadBlock = @{ referenceDate = $reacLive2 } | ConvertTo-Json -Compress
        $contentSyncBlock = New-Object System.Net.Http.StringContent($syncPayloadBlock, [System.Text.Encoding]::UTF8, 'application/json')
        $resSyncBlock = $httpClient.PostAsync("http://localhost:$testPort/api/vacaciones/sync", $contentSyncBlock).Result
        $bodySyncBlock = $resSyncBlock.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        $adAfterBlocked = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled
        $blockedCountInEntries = @(@($bodySyncBlock.entries) | Where-Object { $_.estado -eq 'BloqueadoPorRetiro' }).Count

        Assert-Condition -TestName "E2E Live: Salvaguarda Anti-Retirados ABORTA reactivacion de 'henkia.pruebas' retirada con '(R)'/AL_INACTIVOS (->BloqueadoPorRetiro)" `
            -Condition ([int]$resSyncBlock.StatusCode -eq 200 -and $bodySyncBlock.blockedByRetirementCount -eq 1 -and $bodySyncBlock.enabledCount -eq 0 -and $adAfterBlocked.Enabled -eq $false -and $blockedCountInEntries -eq 1) `
            -FailureMessage "Respuesta Sync Bloqueo: $($bodySyncBlock | ConvertTo-Json -Compress) | AD Enabled=$($adAfterBlocked.Enabled)"

        # 4.14. GET /api/vacaciones retorna registros, alertas de retiro y log
        $resVacList = $httpClient.GetAsync("http://localhost:$testPort/api/vacaciones").Result
        $bodyVacList = $resVacList.Content.ReadAsStringAsync().Result | ConvertFrom-Json
        Assert-Condition -TestName "E2E Live: GET /api/vacaciones devuelve agenda, alertas de BloqueadoPorRetiro y bitacora (HTTP 200)" `
            -Condition ([int]$resVacList.StatusCode -eq 200 -and $bodyVacList.success -eq $true -and @($bodyVacList.alerts).Count -ge 1 -and @($bodyVacList.logLines).Count -ge 1)
    } finally {
        Restore-HenkiaPruebasState
        $httpClient.Dispose()
        $proc.WaitForExit(3000) | Out-Null
        if (-not $proc.HasExited) {
            try { $proc.Kill() } catch {}
        }
        if (Test-Path -Path $liveVacDir) {
            Remove-Item -Path $liveVacDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # 4.15. Verificar que 'henkia.pruebas' fue restaurada exitosamente a su estado, descripcion y OU originales
    $adRestored = Get-ADUser -Identity 'henkia.pruebas' -Properties Enabled, Description, DistinguishedName
    $ouRestored = $adRestored.DistinguishedName -replace '^CN=[^,]+,', ''
    Assert-Condition -TestName "E2E Live: Restauracion post-test devuelve 'henkia.pruebas' a Enabled=True, Descripcion original y OU AL_EXTERNOS" `
        -Condition ($adRestored.Enabled -eq $true -and $adRestored.Description -eq $originalDescription -and $ouRestored -eq $originalOU) `
        -FailureMessage "Estado tras restauracion: Enabled=$($adRestored.Enabled), Desc=$($adRestored.Description), OU=$ouRestored"
}

Write-Host "--------------------------------------------------------"
Write-Host "Total: $totalTests | Aprobadas: $passedTests | Fallidas: $failedTests"

if ($failedTests -gt 0) {
    exit 1
}
