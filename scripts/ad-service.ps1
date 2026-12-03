# Servicio de integracion con Active Directory y Control de Acceso
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Grupos de Active Directory autorizados por defecto para usar la aplicacion
$script:AuthorizedADGroups = @(
    'Creacion Cuentas y Equipos',
    'Admins. del dominio',
    'Domain Admins'
)

# Ruta de la Unidad Organizativa de cuentas inactivas para Paz y Salvo
$script:InactiveOUDistinguishedName = 'OU=AL_INACTIVOS,OU=USUARIOS,OU=E_ALIAR,DC=aliar,DC=com,DC=co'

# Rutas locales por defecto para persistencia y bitacora de Vacaciones Programadas
$script:ProjectRootPath = Split-Path -Parent $PSScriptRoot
$script:DefaultVacationsStorePath = Join-Path (Join-Path $script:ProjectRootPath 'data') 'vacaciones.json'
$script:DefaultVacationsLogPath = Join-Path (Join-Path $script:ProjectRootPath 'logs') 'vacaciones.log'

function Initialize-ADModule {
    if (-not (Get-Module -Name ActiveDirectory)) {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
            throw "El modulo ActiveDirectory (RSAT) no esta instalado en este equipo."
        }
        Import-Module ActiveDirectory -WarningAction SilentlyContinue -ErrorAction Stop
    }
}

function Get-CurrentWindowsIdentityInfo {
    $windowsIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($null -eq $windowsIdentity -or [string]::IsNullOrWhiteSpace($windowsIdentity.Name)) {
        throw "No fue posible determinar la identidad de la sesion de Windows actual."
    }

    $fullName = $windowsIdentity.Name
    $domain = ''
    $samAccountName = $fullName

    if ($fullName -match '^([^\\]+)\\(.+)$') {
        $domain = $Matches[1]
        $samAccountName = $Matches[2]
    }

    return [PSCustomObject]@{
        FullName       = $fullName
        Domain         = $domain
        SamAccountName = $samAccountName
        Identity       = $windowsIdentity
    }
}

function Get-AnalystSession {
    param(
        [string]$SamAccountName = '',
        [string[]]$AllowedGroups = $script:AuthorizedADGroups
    )

    $identityInfo = Get-CurrentWindowsIdentityInfo
    $targetUser = if ([string]::IsNullOrWhiteSpace($SamAccountName)) {
        $identityInfo.SamAccountName
    } else {
        $SamAccountName.Trim()
    }

    $domainUser = if ([string]::IsNullOrWhiteSpace($SamAccountName)) {
        $identityInfo.FullName
    } elseif (-not [string]::IsNullOrWhiteSpace($identityInfo.Domain)) {
        "$($identityInfo.Domain)\$targetUser"
    } else {
        $targetUser
    }

    try {
        Initialize-ADModule

        $adUser = Get-ADUser -Identity $targetUser -Properties MemberOf, DisplayName, Enabled -ErrorAction Stop

        if (-not $adUser.Enabled) {
            return [PSCustomObject]@{
                success      = $false
                authorized   = $false
                user         = $adUser.SamAccountName
                domainUser   = $domainUser
                displayName  = [string]$adUser.DisplayName
                matchedGroup = $null
                message      = "Acceso denegado: la cuenta del analista '$domainUser' se encuentra inhabilitada."
            }
        }

        $userGroups = @()
        if ($null -ne $adUser.MemberOf) {
            foreach ($dn in $adUser.MemberOf) {
                if ($dn -match '^CN=([^,]+),') {
                    $userGroups += $Matches[1]
                }
            }
        }

        $matchedGroup = $null
        foreach ($allowed in $AllowedGroups) {
            foreach ($ug in $userGroups) {
                if ([string]::Equals($ug.Trim(), $allowed.Trim(), [System.StringComparison]::OrdinalIgnoreCase)) {
                    $matchedGroup = $ug
                    break
                }
            }
            if ($null -ne $matchedGroup) {
                break
            }
        }

        if ($null -ne $matchedGroup) {
            return [PSCustomObject]@{
                success      = $true
                authorized   = $true
                user         = $adUser.SamAccountName
                domainUser   = $domainUser
                displayName  = [string]$adUser.DisplayName
                matchedGroup = $matchedGroup
                message      = "Sesion autorizada correctamente."
            }
        } else {
            $gruposRequeridos = ($AllowedGroups -join ' / ')
            return [PSCustomObject]@{
                success      = $false
                authorized   = $false
                user         = $adUser.SamAccountName
                domainUser   = $domainUser
                displayName  = [string]$adUser.DisplayName
                matchedGroup = $null
                message      = "Acceso denegado: el usuario '$domainUser' no pertenece al grupo autorizado ($gruposRequeridos)."
            }
        }
    } catch {
        return [PSCustomObject]@{
            success      = $false
            authorized   = $false
            user         = $targetUser
            domainUser   = $domainUser
            displayName  = ''
            matchedGroup = $null
            message      = "No se pudo validar la autorizacion en Active Directory: $($_.Exception.Message)"
        }
    }
}

function Test-ValidUsernameFormat {
    param(
        [AllowEmptyString()]
        [string]$Username
    )

    if ([string]::IsNullOrWhiteSpace($Username)) {
        return $false
    }

    $trimmed = $Username.Trim()
    if ($trimmed.Length -gt 64) {
        return $false
    }

    # Acepta letras Unicode (incluyendo ñ, Ñ y vocales con tilde), numeros, puntos, guiones y guion bajo sin espacios
    return ($trimmed -match '^[\p{L}\p{N}._-]+$')
}

function Get-TargetADUser {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Username
    )

    Initialize-ADModule

    try {
        return Get-ADUser -Identity $Username -Properties LockedOut, Enabled, DisplayName -ErrorAction Stop
    } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        return $null
    } catch {
        if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException' -or $_.FullyQualifiedErrorId -like '*ADIdentityNotFoundException*') {
            return $null
        }
        throw
    }
}

function Invoke-UserUnlock {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Username,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$UnlockAccountCommand = $null
    )

    $cleanUser = if ($null -ne $Username) { $Username.Trim().ToLowerInvariant() } else { '' }

    if (-not (Test-ValidUsernameFormat -Username $cleanUser)) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'INVALID_FORMAT'
            title      = 'Formato de usuario inválido'
            message    = 'Ingrese un nombre de usuario de dominio válido sin espacios.'
            user       = $null
        }
    }

    try {
        $adUser = if ($null -ne $GetUserCommand) {
            & $GetUserCommand $cleanUser
        } else {
            Get-TargetADUser -Username $cleanUser
        }

        if ($null -eq $adUser) {
            return [PSCustomObject]@{
                httpStatus = 404
                success    = $false
                code       = 'USER_NOT_FOUND'
                title      = 'Usuario no encontrado'
                message    = "La cuenta '$cleanUser' no existe en el Directorio Activo."
                user       = $null
            }
        }

        $userSummary = [PSCustomObject]@{
            username    = [string]$adUser.SamAccountName
            displayName = [string]$adUser.DisplayName
            enabled     = [bool]$adUser.Enabled
            lockedOut   = [bool]$adUser.LockedOut
        }

        # Regla de Negocio 1: Si el usuario esta INHABILITADO (Disabled), NO se puede desbloquear
        if (-not [bool]$adUser.Enabled) {
            return [PSCustomObject]@{
                httpStatus = 422
                success    = $false
                code       = 'ACCOUNT_DISABLED'
                title      = 'Cuenta inhabilitada'
                message    = "No es posible desbloquear al usuario '$cleanUser' porque su cuenta se encuentra INHABILITADA en el Directorio Activo."
                user       = $userSummary
            }
        }

        # Regla de Negocio 2: Si el usuario esta HABILITADO pero NO tiene estado de bloqueo activo
        if (-not [bool]$adUser.LockedOut) {
            return [PSCustomObject]@{
                httpStatus = 422
                success    = $false
                code       = 'ACCOUNT_NOT_LOCKED'
                title      = 'Cuenta sin bloqueo activo'
                message    = "La cuenta '$cleanUser' se encuentra habilitada y no presenta bloqueo por intentos fallidos en el Directorio Activo."
                user       = $userSummary
            }
        }

        # Regla de Negocio 3: Solo se desbloquea si Enabled = True y LockedOut = True
        if ($null -ne $UnlockAccountCommand) {
            & $UnlockAccountCommand $cleanUser
        } else {
            Initialize-ADModule
            Unlock-ADAccount -Identity $cleanUser -ErrorAction Stop
        }

        $userSummary.lockedOut = $false
        $displayLabel = if (-not [string]::IsNullOrWhiteSpace($userSummary.displayName)) {
            " ($($userSummary.displayName))"
        } else {
            ""
        }

        return [PSCustomObject]@{
            httpStatus = 200
            success    = $true
            code       = 'UNLOCKED_SUCCESS'
            title      = 'Desbloqueo exitoso'
            message    = "La cuenta '$cleanUser'$displayLabel ha sido desbloqueada exitosamente en el Directorio Activo."
            user       = $userSummary
        }
    } catch {
        return [PSCustomObject]@{
            httpStatus = 500
            success    = $false
            code       = 'AD_ERROR'
            title      = 'Error en Active Directory'
            message    = "Ocurrió un error al procesar la cuenta '$cleanUser' en Active Directory: $($_.Exception.Message)"
            user       = $null
        }
    }
}

function Invoke-UserStatusCheck {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Username,
        [scriptblock]$GetUserCommand = $null
    )

    $cleanUser = if ($null -ne $Username) { $Username.Trim().ToLowerInvariant() } else { '' }

    if (-not (Test-ValidUsernameFormat -Username $cleanUser)) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'INVALID_FORMAT'
            title      = 'Formato de usuario inválido'
            message    = 'Ingrese un nombre de usuario de dominio válido sin espacios.'
            user       = $null
        }
    }

    try {
        $adUser = if ($null -ne $GetUserCommand) {
            & $GetUserCommand $cleanUser
        } else {
            Get-TargetADUser -Username $cleanUser
        }

        if ($null -eq $adUser) {
            return [PSCustomObject]@{
                httpStatus = 404
                success    = $false
                code       = 'USER_NOT_FOUND'
                title      = 'Usuario no encontrado'
                message    = "La cuenta '$cleanUser' no existe en el Directorio Activo."
                user       = $null
            }
        }

        $userSummary = [PSCustomObject]@{
            username    = [string]$adUser.SamAccountName
            displayName = [string]$adUser.DisplayName
            enabled     = [bool]$adUser.Enabled
            lockedOut   = [bool]$adUser.LockedOut
        }

        if (-not [bool]$adUser.Enabled) {
            return [PSCustomObject]@{
                httpStatus = 422
                success    = $false
                code       = 'ACCOUNT_DISABLED'
                title      = 'Cuenta inhabilitada'
                message    = "No es posible cambiar la contraseña del usuario '$cleanUser' porque su cuenta se encuentra INHABILITADA en el Directorio Activo."
                user       = $userSummary
            }
        }

        return [PSCustomObject]@{
            httpStatus = 200
            success    = $true
            code       = 'USER_VALID'
            title      = 'Usuario válido'
            message    = "La cuenta '$cleanUser' está habilitada."
            user       = $userSummary
        }
    } catch {
        return [PSCustomObject]@{
            httpStatus = 500
            success    = $false
            code       = 'AD_ERROR'
            title      = 'Error en Active Directory'
            message    = "Ocurrió un error al consultar la cuenta '$cleanUser' en Active Directory: $($_.Exception.Message)"
            user       = $null
        }
    }
}

function Invoke-UserPasswordReset {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Username,
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$NewPassword,
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$ConfirmPassword,
        [bool]$ChangePasswordAtLogon = $true,
        [bool]$UnlockAccount = $false,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$SetPasswordCommand = $null,
        [scriptblock]$SetChangeAtLogonCommand = $null,
        [scriptblock]$UnlockAccountCommand = $null
    )

    $cleanUser = if ($null -ne $Username) { $Username.Trim().ToLowerInvariant() } else { '' }

    if (-not (Test-ValidUsernameFormat -Username $cleanUser)) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'INVALID_FORMAT'
            title      = 'Formato de usuario inválido'
            message    = 'Ingrese un nombre de usuario de dominio válido sin espacios.'
            user       = $null
        }
    }

    if ([string]::IsNullOrEmpty($NewPassword) -or [string]::IsNullOrEmpty($ConfirmPassword)) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'EMPTY_PASSWORD'
            title      = 'Contraseña requerida'
            message    = 'Los campos Contraseña nueva y Confirmar contraseña no pueden estar vacíos.'
            user       = $null
        }
    }

    if ($NewPassword -cne $ConfirmPassword) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'PASSWORD_MISMATCH'
            title      = 'Las contraseñas no coinciden'
            message    = 'La contraseña nueva y su confirmación deben coincidir exactamente.'
            user       = $null
        }
    }

    try {
        $adUser = if ($null -ne $GetUserCommand) {
            & $GetUserCommand $cleanUser
        } else {
            Get-TargetADUser -Username $cleanUser
        }

        if ($null -eq $adUser) {
            return [PSCustomObject]@{
                httpStatus = 404
                success    = $false
                code       = 'USER_NOT_FOUND'
                title      = 'Usuario no encontrado'
                message    = "La cuenta '$cleanUser' no existe en el Directorio Activo."
                user       = $null
            }
        }

        $userSummary = [PSCustomObject]@{
            username    = [string]$adUser.SamAccountName
            displayName = [string]$adUser.DisplayName
            enabled     = [bool]$adUser.Enabled
            lockedOut   = [bool]$adUser.LockedOut
        }

        # Regla de Negocio Estricta: Si el usuario esta INHABILITADO, NO se puede cambiar su contrasena
        if (-not [bool]$adUser.Enabled) {
            return [PSCustomObject]@{
                httpStatus = 422
                success    = $false
                code       = 'ACCOUNT_DISABLED'
                title      = 'Cuenta inhabilitada'
                message    = "No es posible cambiar la contraseña del usuario '$cleanUser' porque su cuenta se encuentra INHABILITADA en el Directorio Activo."
                user       = $userSummary
            }
        }

        $securePassword = ConvertTo-SecureString -String $NewPassword -AsPlainText -Force

        if ($null -ne $SetPasswordCommand) {
            & $SetPasswordCommand $cleanUser $securePassword
        } else {
            Initialize-ADModule
            Set-ADAccountPassword -Identity $cleanUser -Reset -NewPassword $securePassword -ErrorAction Stop
        }

        if ($null -ne $SetChangeAtLogonCommand) {
            & $SetChangeAtLogonCommand $cleanUser $ChangePasswordAtLogon
        } else {
            Initialize-ADModule
            if ($ChangePasswordAtLogon) {
                Set-ADUser -Identity $cleanUser -PasswordNeverExpires $false -ChangePasswordAtLogon $true -ErrorAction Stop
            } else {
                Set-ADUser -Identity $cleanUser -ChangePasswordAtLogon $false -ErrorAction Stop
            }
        }

        if ($UnlockAccount) {
            if ($null -ne $UnlockAccountCommand) {
                & $UnlockAccountCommand $cleanUser
            } else {
                Initialize-ADModule
                Unlock-ADAccount -Identity $cleanUser -ErrorAction Stop
            }
            $userSummary.lockedOut = $false
        }

        $displayLabel = if (-not [string]::IsNullOrWhiteSpace($userSummary.displayName)) {
            " ($($userSummary.displayName))"
        } else {
            ""
        }

        $details = @("La contraseña de la cuenta '$cleanUser'$displayLabel ha sido restablecida exitosamente.")
        if ($ChangePasswordAtLogon) {
            $details += "El usuario deberá cambiar la contraseña en el siguiente inicio de sesión."
        }
        if ($UnlockAccount) {
            $details += "La cuenta también fue desbloqueada."
        }

        return [PSCustomObject]@{
            httpStatus = 200
            success    = $true
            code       = 'PASSWORD_RESET_SUCCESS'
            title      = 'Cambio de contraseña exitoso'
            message    = ($details -join ' ')
            user       = $userSummary
        }
    } catch {
        $isPolicyError = ($_.Exception.GetType().Name -eq 'ADPasswordComplexityException') -or ($_.FullyQualifiedErrorId -like '*ADPasswordComplexityException*')
        $statusCode = if ($isPolicyError) { 422 } else { 500 }
        $errorCode = if ($isPolicyError) { 'PASSWORD_POLICY_ERROR' } else { 'AD_ERROR' }
        $errorTitle = if ($isPolicyError) { 'Política de contraseñas del dominio' } else { 'Error al restablecer contraseña' }

        return [PSCustomObject]@{
            httpStatus = $statusCode
            success    = $false
            code       = $errorCode
            title      = $errorTitle
            message    = "No fue posible cambiar la contraseña de '$cleanUser' en Active Directory: $($_.Exception.Message)"
            user       = $null
        }
    }
}

function ConvertTo-NormalizedADSearchText {
    param(
        [AllowEmptyString()]
        [string]$InputText = ''
    )

    if ([string]::IsNullOrWhiteSpace($InputText)) {
        return ''
    }

    # 1. Reemplazar el caracter de reemplazo Unicode U+FFFD (si el CSV ya venia corrupto de origen) por comodin '*'
    $text = $InputText.Trim() -replace "[$([char]0xFFFD)]+", '*'

    # 2. Descomponer caracteres Unicode (FormD) para separar letras base de tildes, dieresis y virgulilla de la ñ/Ñ
    $formD = $text.Normalize([System.Text.NormalizationForm]::FormD)
    $sb = New-Object System.Text.StringBuilder

    foreach ($ch in $formD.ToCharArray()) {
        $category = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch)
        if ($category -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$sb.Append($ch)
        }
    }

    $clean = $sb.ToString().Normalize([System.Text.NormalizationForm]::FormC)

    # 3. Compactar espacios multiples y comodines repetidos
    $clean = ($clean -replace '\s+', ' ').Trim()
    $clean = $clean -replace '\*{2,}', '*'

    return $clean
}

function ConvertFrom-CsvToMatrix {
    param(
        [AllowEmptyString()]
        [string]$CsvText = ''
    )

    if ([string]::IsNullOrWhiteSpace($CsvText)) {
        return ,(@())
    }

    $cleanText = $CsvText.TrimStart([char]0xFEFF)
    $chars = $cleanText.ToCharArray()
    $len = $chars.Length

    # Detectar delimitador (',' vs ';') contando ocurrencias fuera de comillas en los primeros 4000 caracteres
    $sampleLimit = [Math]::Min($len, 4000)
    $inQuotesSample = $false
    $commaCount = 0
    $semicolonCount = 0

    for ($s = 0; $s -lt $sampleLimit; $s++) {
        $c = $chars[$s]
        if ($c -eq '"') {
            $inQuotesSample = -not $inQuotesSample
        } elseif (-not $inQuotesSample) {
            if ($c -eq ',') { $commaCount++ }
            elseif ($c -eq ';') { $semicolonCount++ }
        }
    }

    $delimiter = if ($semicolonCount -gt $commaCount) { [char]';' } else { [char]',' }

    $rows = New-Object System.Collections.Generic.List[object]
    $currentRow = New-Object System.Collections.Generic.List[string]
    $cellSb = New-Object System.Text.StringBuilder
    $inQuotes = $false

    for ($i = 0; $i -lt $len; $i++) {
        $ch = $chars[$i]

        if ($inQuotes) {
            if ($ch -eq '"') {
                if (($i + 1) -lt $len -and $chars[$i + 1] -eq '"') {
                    [void]$cellSb.Append('"')
                    $i++
                } else {
                    $inQuotes = $false
                }
            } else {
                [void]$cellSb.Append($ch)
            }
        } else {
            if ($ch -eq '"') {
                $inQuotes = $true
            } elseif ($ch -eq $delimiter) {
                [void]$currentRow.Add($cellSb.ToString())
                [void]$cellSb.Clear()
            } elseif ($ch -eq "`r" -or $ch -eq "`n") {
                if ($ch -eq "`r" -and ($i + 1) -lt $len -and $chars[$i + 1] -eq "`n") {
                    $i++
                }
                [void]$currentRow.Add($cellSb.ToString())
                [void]$cellSb.Clear()
                [void]$rows.Add($currentRow.ToArray())
                $currentRow = New-Object System.Collections.Generic.List[string]
            } else {
                [void]$cellSb.Append($ch)
            }
        }
    }

    if ($cellSb.Length -gt 0 -or $currentRow.Count -gt 0) {
        [void]$currentRow.Add($cellSb.ToString())
        [void]$rows.Add($currentRow.ToArray())
    }

    return ,($rows.ToArray())
}

function Get-ExcelColumnIndexFromCellRef {
    param(
        [AllowEmptyString()]
        [string]$CellRef = ''
    )

    if ([string]::IsNullOrWhiteSpace($CellRef)) {
        return -1
    }

    if ($CellRef -notmatch '^([A-Za-z]+)') {
        return -1
    }

    $letters = $Matches[1].ToUpperInvariant()
    $colIndex = 0
    foreach ($ch in $letters.ToCharArray()) {
        $colIndex = ($colIndex * 26) + ([int][char]$ch - [int][char]'A' + 1)
    }

    return ($colIndex - 1)
}

function ConvertFrom-XlsxBase64ToSheetsMatrix {
    param(
        [Parameter(Mandatory = $true)]
        [string]$XlsxBase64,
        [switch]$ReadAllColumns
    )

    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop

    $cleanBase64 = ($XlsxBase64.Trim() -replace '^data:[^;]+;base64,', '')
    $bytes = [Convert]::FromBase64String($cleanBase64)

    $memStream = New-Object System.IO.MemoryStream(,$bytes)
    $zip = $null

    try {
        $zip = New-Object System.IO.Compression.ZipArchive($memStream, [System.IO.Compression.ZipArchiveMode]::Read)

        # 1. Leer tabla de textos compartidos (xl/sharedStrings.xml) si existe
        $sharedStrings = New-Object System.Collections.Generic.List[string]
        $ssEntry = $zip.Entries | Where-Object { $_.FullName -ieq 'xl/sharedStrings.xml' } | Select-Object -First 1

        if ($null -ne $ssEntry) {
            $ssStream = $ssEntry.Open()
            $ssReader = New-Object System.IO.StreamReader($ssStream, [System.Text.Encoding]::UTF8)
            try {
                [xml]$ssXml = $ssReader.ReadToEnd()
                $siNodes = $ssXml.SelectNodes("//*[local-name()='si']")
                if ($null -ne $siNodes) {
                    foreach ($si in $siNodes) {
                        $tNodes = $si.SelectNodes(".//*[local-name()='t']")
                        if ($null -ne $tNodes -and $tNodes.Count -gt 0) {
                            $parts = @($tNodes | ForEach-Object { $_.InnerText })
                            [void]$sharedStrings.Add(($parts -join ''))
                        } else {
                            [void]$sharedStrings.Add('')
                        }
                    }
                }
            } finally {
                $ssReader.Close()
                $ssStream.Close()
            }
        }

        # 2. Localizar hojas de trabajo (xl/worksheets/sheet*.xml) en orden
        $sheetEntries = @(
            $zip.Entries |
            Where-Object { $_.FullName -imatch '^xl/worksheets/sheet\d*\.xml$' } |
            Sort-Object {
                if ($_.Name -match '(\d+)') { [int]$Matches[1] } else { 0 }
            }
        )

        if ($sheetEntries.Count -eq 0) {
            throw "El archivo .xlsx no contiene hojas de cálculo válidas."
        }

        $sheetsList = New-Object System.Collections.Generic.List[object]

        foreach ($sheetEntry in $sheetEntries) {
            $sheetStream = $sheetEntry.Open()
            $sheetReader = New-Object System.IO.StreamReader($sheetStream, [System.Text.Encoding]::UTF8)
            try {
                [xml]$sheetXml = $sheetReader.ReadToEnd()
                $rowNodes = $sheetXml.SelectNodes("//*[local-name()='sheetData']/*[local-name()='row']")
                $sheetRows = New-Object System.Collections.Generic.List[object]
                $maxColNeeded = -1

                if ($null -ne $rowNodes) {
                    foreach ($rowNode in $rowNodes) {
                        $cellNodes = $rowNode.SelectNodes("./*[local-name()='c']")
                        if ($null -eq $cellNodes -or $cellNodes.Count -eq 0) {
                            [void]$sheetRows.Add(@())
                            continue
                        }

                        $rowCells = New-Object System.Collections.Generic.List[string]
                        $nextSequentialCol = 0
                        $seenNombreInRow = -1
                        $seenApellidoInRow = -1

                        foreach ($cellNode in $cellNodes) {
                            $refAttr = $cellNode.GetAttribute('r')
                            $colIdx = Get-ExcelColumnIndexFromCellRef -CellRef $refAttr
                            if ($colIdx -lt 0) {
                                $colIdx = $nextSequentialCol
                            }

                            # Si ya se identificaron las columnas NOMBRE y APELLIDO en esta hoja (modo inhabilitacion masiva), detener lectura en la columna limite
                            if (-not $ReadAllColumns -and $maxColNeeded -ge 0 -and $colIdx -gt $maxColNeeded) {
                                break
                            }

                            while ($rowCells.Count -lt $colIdx) {
                                [void]$rowCells.Add('')
                            }

                            $cellType = $cellNode.GetAttribute('t')
                            $cellText = ''

                            if ($cellType -eq 's') {
                                $vNode = $cellNode.SelectSingleNode("./*[local-name()='v']")
                                if ($null -ne $vNode -and -not [string]::IsNullOrWhiteSpace($vNode.InnerText)) {
                                    $ssIdx = 0
                                    if ([int]::TryParse($vNode.InnerText.Trim(), [ref]$ssIdx) -and $ssIdx -ge 0 -and $ssIdx -lt $sharedStrings.Count) {
                                        $cellText = $sharedStrings[$ssIdx]
                                    }
                                }
                            } elseif ($cellType -eq 'inlineStr') {
                                $tNodes = $cellNode.SelectNodes(".//*[local-name()='t']")
                                if ($null -ne $tNodes -and $tNodes.Count -gt 0) {
                                    $parts = @($tNodes | ForEach-Object { $_.InnerText })
                                    $cellText = ($parts -join '')
                                }
                            } else {
                                $vNode = $cellNode.SelectSingleNode("./*[local-name()='v']")
                                if ($null -ne $vNode) {
                                    $cellText = $vNode.InnerText
                                }
                            }

                            [void]$rowCells.Add($cellText)
                            $nextSequentialCol = $colIdx + 1

                            if (-not $ReadAllColumns -and $maxColNeeded -lt 0) {
                                $normCandidate = (ConvertTo-NormalizedADSearchText -InputText $cellText).Trim().ToUpperInvariant()
                                if ($seenNombreInRow -lt 0 -and $normCandidate -eq 'NOMBRE') {
                                    $seenNombreInRow = $colIdx
                                } elseif ($seenApellidoInRow -lt 0 -and $normCandidate -eq 'APELLIDO') {
                                    $seenApellidoInRow = $colIdx
                                }

                                if ($seenNombreInRow -ge 0 -and $seenApellidoInRow -ge 0) {
                                    $maxColNeeded = [Math]::Max($seenNombreInRow, $seenApellidoInRow)
                                    break
                                }
                            }
                        }

                        [void]$sheetRows.Add($rowCells.ToArray())
                    }
                }

                [void]$sheetsList.Add($sheetRows.ToArray())
            } finally {
                $sheetReader.Close()
                $sheetStream.Close()
            }
        }

        return ,($sheetsList.ToArray())
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
        if ($null -ne $memStream) { $memStream.Dispose() }
    }
}

function Get-NombreApellidoRecordsFromMatrix {
    param(
        [AllowEmptyCollection()]
        [object[]]$Rows
    )

    if ($null -eq $Rows -or $Rows.Count -eq 0) {
        return [PSCustomObject]@{
            FoundHeaders    = $false
            DetectedHeaders = @()
            Records         = @()
        }
    }

    $headerRowIndex = -1
    $nombreColIdx = -1
    $apellidoColIdx = -1
    $detectedSample = @()

    for ($r = 0; $r -lt $Rows.Count; $r++) {
        $row = @($Rows[$r])
        if ($row.Count -eq 0) {
            continue
        }

        $tempNombreIdx = -1
        $tempApellidoIdx = -1
        $nonEmptyCellsInRow = @()

        for ($c = 0; $c -lt $row.Count; $c++) {
            $cellVal = if ($null -ne $row[$c]) { [string]$row[$c] } else { '' }
            $normHeader = (ConvertTo-NormalizedADSearchText -InputText $cellVal).Trim().ToUpperInvariant()

            if (-not [string]::IsNullOrWhiteSpace($normHeader)) {
                $nonEmptyCellsInRow += $normHeader
            }

            if ($tempNombreIdx -lt 0 -and $normHeader -eq 'NOMBRE') {
                $tempNombreIdx = $c
            } elseif ($tempApellidoIdx -lt 0 -and $normHeader -eq 'APELLIDO') {
                $tempApellidoIdx = $c
            }

            # Detener la lectura de columnas apenas se encuentren NOMBRE y APELLIDO (ignora columnas repetidas posteriores)
            if ($tempNombreIdx -ge 0 -and $tempApellidoIdx -ge 0) {
                break
            }
        }

        if ($detectedSample.Count -eq 0 -and $nonEmptyCellsInRow.Count -gt 0) {
            $detectedSample = $nonEmptyCellsInRow
        }

        if ($tempNombreIdx -ge 0 -and $tempApellidoIdx -ge 0) {
            $headerRowIndex = $r
            $nombreColIdx = $tempNombreIdx
            $apellidoColIdx = $tempApellidoIdx
            break
        }
    }

    if ($headerRowIndex -lt 0) {
        return [PSCustomObject]@{
            FoundHeaders    = $false
            DetectedHeaders = $detectedSample
            Records         = @()
        }
    }

    $records = New-Object System.Collections.Generic.List[object]

    for ($r = ($headerRowIndex + 1); $r -lt $Rows.Count; $r++) {
        $row = @($Rows[$r])

        $rawNom = if ($nombreColIdx -lt $row.Count -and $null -ne $row[$nombreColIdx]) { [string]$row[$nombreColIdx] } else { '' }
        $rawApe = if ($apellidoColIdx -lt $row.Count -and $null -ne $row[$apellidoColIdx]) { [string]$row[$apellidoColIdx] } else { '' }

        $nom = $rawNom.Trim()
        $ape = $rawApe.Trim()

        if ($nom -in @('NaN', '0', 'N/A')) { $nom = '' }
        if ($ape -in @('NaN', '0', 'N/A')) { $ape = '' }

        if ([string]::IsNullOrWhiteSpace($nom) -and [string]::IsNullOrWhiteSpace($ape)) {
            if ($records.Count -gt 0) {
                # Fin de la tabla principal de colaboradores
                break
            }
            continue
        }

        [void]$records.Add([PSCustomObject]@{
            Nombre   = $nom
            Apellido = $ape
        })
    }

    return [PSCustomObject]@{
        FoundHeaders    = $true
        DetectedHeaders = @('NOMBRE', 'APELLIDO')
        Records         = $records.ToArray()
    }
}

function Invoke-BulkDisablePreview {
    param(
        [AllowEmptyString()]
        [string]$CsvContent = '',
        [AllowEmptyString()]
        [string]$XlsxBase64 = '',
        [scriptblock]$SearchUsersCommand = $null
    )

    $hasCsv = -not [string]::IsNullOrWhiteSpace($CsvContent)
    $hasXlsx = -not [string]::IsNullOrWhiteSpace($XlsxBase64)

    if (-not $hasCsv -and -not $hasXlsx) {
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'EMPTY_CSV'
            title         = 'Archivo vacío'
            message       = 'El archivo seleccionado está vacío.'
            users         = @()
            unmatchedRows = @()
        }
    }

    $tableExtract = $null

    if ($hasXlsx) {
        try {
            $sheets = ConvertFrom-XlsxBase64ToSheetsMatrix -XlsxBase64 $XlsxBase64
            foreach ($sheetRows in $sheets) {
                $candidate = Get-NombreApellidoRecordsFromMatrix -Rows $sheetRows
                if ($null -eq $tableExtract) {
                    $tableExtract = $candidate
                }
                if ($candidate.FoundHeaders) {
                    $tableExtract = $candidate
                    break
                }
            }
        } catch {
            return [PSCustomObject]@{
                httpStatus    = 400
                success       = $false
                code          = 'INVALID_CSV_FORMAT'
                title         = 'Error de formato Excel (.xlsx)'
                message       = "No fue posible procesar el archivo Excel (.xlsx): $($_.Exception.Message)"
                users         = @()
                unmatchedRows = @()
            }
        }
    } else {
        try {
            $matrix = ConvertFrom-CsvToMatrix -CsvText $CsvContent
            if ($null -eq $matrix -or $matrix.Count -eq 0) {
                return [PSCustomObject]@{
                    httpStatus    = 400
                    success       = $false
                    code          = 'EMPTY_CSV'
                    title         = 'Archivo vacío'
                    message       = 'El archivo no contiene líneas válidas.'
                    users         = @()
                    unmatchedRows = @()
                }
            }
            $tableExtract = Get-NombreApellidoRecordsFromMatrix -Rows $matrix
        } catch {
            return [PSCustomObject]@{
                httpStatus    = 400
                success       = $false
                code          = 'INVALID_CSV_FORMAT'
                title         = 'Error de formato de archivo'
                message       = "No fue posible procesar el archivo: $($_.Exception.Message)"
                users         = @()
                unmatchedRows = @()
            }
        }
    }

    if ($null -eq $tableExtract -or (-not $tableExtract.FoundHeaders)) {
        $detectedList = if ($null -ne $tableExtract -and $tableExtract.DetectedHeaders.Count -gt 0) {
            ($tableExtract.DetectedHeaders -join ', ')
        } else {
            'Ninguna'
        }
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'INVALID_CSV_HEADERS'
            title         = 'Columnas requeridas faltantes'
            message       = "El archivo debe contener una fila con las columnas 'NOMBRE' y 'APELLIDO'. Columnas detectadas: $detectedList"
            users         = @()
            unmatchedRows = @()
        }
    }

    $extractedRecords = @($tableExtract.Records)
    if ($extractedRecords.Count -eq 0) {
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'EMPTY_CSV_ROWS'
            title         = 'Sin filas de datos'
            message       = 'El archivo no contiene filas de colaboradores debajo de los encabezados NOMBRE y APELLIDO.'
            users         = @()
            unmatchedRows = @()
        }
    }

    $foundUsers = @()
    $unmatchedRows = @()
    $seenUsers = @{}

    try {
        if ($null -eq $SearchUsersCommand) {
            Initialize-ADModule
        }

        foreach ($rec in $extractedRecords) {
            $nombreOriginal = if ($null -ne $rec.Nombre) { [string]$rec.Nombre } else { '' }
            $apellidoOriginal = if ($null -ne $rec.Apellido) { [string]$rec.Apellido } else { '' }

            if ([string]::IsNullOrWhiteSpace($nombreOriginal) -and [string]::IsNullOrWhiteSpace($apellidoOriginal)) {
                continue
            }

            # Normalizar Ñ -> N, vocales con tilde/dieresis -> vocales simples, y U+FFFD -> '*'
            $nombre = ConvertTo-NormalizedADSearchText -InputText $nombreOriginal
            $apellido = ConvertTo-NormalizedADSearchText -InputText $apellidoOriginal

            $matchesAD = @()
            if ($null -ne $SearchUsersCommand) {
                $matchesAD = @(& $SearchUsersCommand $nombre $apellido)
            } else {
                $safeNombre = $nombre -replace "'", "''"
                $safeApellido = $apellido -replace "'", "''"

                $primaryFilter = "Enabled -eq '$true' -and GivenName -like '*$safeNombre*' -and Surname -like '*$safeApellido*'"
                $matchesAD = @(Get-ADUser -Filter $primaryFilter -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop)

                if ($matchesAD.Count -eq 0) {
                    $fallbackFilter = "Enabled -eq '$true' -and (Name -like '*$safeNombre*$safeApellido*' -or DisplayName -like '*$safeNombre*$safeApellido*' -or SamAccountName -like '*$safeNombre*$safeApellido*')"
                    $matchesAD = @(Get-ADUser -Filter $fallbackFilter -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop)
                }

                # Si no hubo coincidencia con el texto sin tildes/Ñ y el original tenia tildes/Ñ, probar tambien con la grafia original
                $hasOriginalVariant = ($nombreOriginal -ne $nombre -or $apellidoOriginal -ne $apellido) -and (-not $nombreOriginal.Contains([char]0xFFFD)) -and (-not $apellidoOriginal.Contains([char]0xFFFD))
                if ($matchesAD.Count -eq 0 -and $hasOriginalVariant) {
                    $safeOrigNombre = $nombreOriginal -replace "'", "''"
                    $safeOrigApellido = $apellidoOriginal -replace "'", "''"

                    $origPrimaryFilter = "Enabled -eq '$true' -and GivenName -like '*$safeOrigNombre*' -and Surname -like '*$safeOrigApellido*'"
                    $matchesAD = @(Get-ADUser -Filter $origPrimaryFilter -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop)

                    if ($matchesAD.Count -eq 0) {
                        $origFallbackFilter = "Enabled -eq '$true' -and (Name -like '*$safeOrigNombre*$safeOrigApellido*' -or DisplayName -like '*$safeOrigNombre*$safeOrigApellido*' -or SamAccountName -like '*$safeOrigNombre*$safeOrigApellido*')"
                        $matchesAD = @(Get-ADUser -Filter $origFallbackFilter -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop)
                    }
                }
            }

            $activeMatches = @($matchesAD | Where-Object { $null -ne $_ -and [bool]$_.Enabled })

            if ($activeMatches.Count -eq 0) {
                $displayLabelNom = if ($nombreOriginal.Contains([char]0xFFFD)) { $nombre } else { $nombreOriginal }
                $displayLabelApe = if ($apellidoOriginal.Contains([char]0xFFFD)) { $apellido } else { $apellidoOriginal }
                $fullNameLabel = ("$displayLabelNom $displayLabelApe").Trim()
                if ($fullNameLabel -notin $unmatchedRows) {
                    $unmatchedRows += $fullNameLabel
                }
                continue
            }

            foreach ($adUser in $activeMatches) {
                $samKey = ([string]$adUser.SamAccountName).Trim().ToLowerInvariant()
                if ($seenUsers.ContainsKey($samKey)) {
                    continue
                }
                $seenUsers[$samKey] = $true

                $displayGiven = if (-not [string]::IsNullOrWhiteSpace($adUser.GivenName)) { [string]$adUser.GivenName } else { $nombre }
                $displaySurname = if (-not [string]::IsNullOrWhiteSpace($adUser.Surname)) { [string]$adUser.Surname } else { $apellido }
                $descText = if ($null -ne $adUser.Description) { [string]$adUser.Description } else { '' }

                $foundUsers += [PSCustomObject]@{
                    nombre      = $displayGiven
                    apellido    = $displaySurname
                    usuario     = [string]$adUser.SamAccountName
                    estado      = 'Activo'
                    descripcion = $descText
                }
            }
        }

        if ($foundUsers.Count -eq 0) {
            return [PSCustomObject]@{
                httpStatus    = 404
                success       = $false
                code          = 'NO_ACTIVE_USERS_FOUND'
                title         = 'Sin coincidencias activas'
                message       = 'No se encontraron usuarios activos en el Directorio Activo para los registros del archivo.'
                users         = @()
                unmatchedRows = $unmatchedRows
            }
        }

        return [PSCustomObject]@{
            httpStatus    = 200
            success       = $true
            code          = 'PREVIEW_READY'
            title         = 'Análisis completado'
            message       = "Se encontraron $($foundUsers.Count) usuario(s) activo(s) en el Directorio Activo."
            users         = $foundUsers
            unmatchedRows = $unmatchedRows
        }
    } catch {
        return [PSCustomObject]@{
            httpStatus    = 500
            success       = $false
            code          = 'AD_SEARCH_ERROR'
            title         = 'Error en búsqueda masiva'
            message       = "Ocurrió un error al consultar Active Directory: $($_.Exception.Message)"
            users         = @()
            unmatchedRows = @()
        }
    }
}

function Invoke-BulkDisableExecute {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$ProcessType,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Usernames,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$SetDescriptionCommand = $null,
        [scriptblock]$MoveObjectCommand = $null
    )

    $cleanProcess = if ($null -ne $ProcessType) { $ProcessType.Trim() } else { '' }
    $normalizedProcess = ''
    if ([string]::Equals($cleanProcess, 'Vacaciones', [System.StringComparison]::OrdinalIgnoreCase)) {
        $normalizedProcess = 'Vacaciones'
    } elseif ([string]::Equals($cleanProcess, 'Paz y Salvo', [System.StringComparison]::OrdinalIgnoreCase)) {
        $normalizedProcess = 'Paz y Salvo'
    } else {
        return [PSCustomObject]@{
            httpStatus     = 400
            success        = $false
            code           = 'INVALID_PROCESS_TYPE'
            title          = 'Tipo de proceso inválido'
            message        = "El tipo de proceso debe ser 'Vacaciones' o 'Paz y Salvo'."
            results        = @()
            processedCount = 0
            failedCount    = 0
        }
    }

    $cleanUsers = @()
    if ($null -ne $Usernames) {
        foreach ($u in $Usernames) {
            if (-not [string]::IsNullOrWhiteSpace($u)) {
                $trimmedUser = $u.Trim().ToLowerInvariant()
                if ($trimmedUser -notin $cleanUsers) {
                    $cleanUsers += $trimmedUser
                }
            }
        }
    }

    if ($cleanUsers.Count -eq 0) {
        return [PSCustomObject]@{
            httpStatus     = 400
            success        = $false
            code           = 'NO_USERS_SELECTED'
            title          = 'Sin usuarios seleccionados'
            message        = 'Debe seleccionar al menos un usuario para ejecutar la inhabilitación.'
            results        = @()
            processedCount = 0
            failedCount    = 0
        }
    }

    if ($null -eq $GetUserCommand -or $null -eq $DisableAccountCommand -or $null -eq $SetDescriptionCommand -or $null -eq $MoveObjectCommand) {
        Initialize-ADModule
    }

    $results = @()
    $processedCount = 0
    $failedCount = 0

    foreach ($cuenta in $cleanUsers) {
        if (-not (Test-ValidUsernameFormat -Username $cuenta)) {
            $failedCount++
            $results += [PSCustomObject]@{
                username = $cuenta
                success  = $false
                message  = "Formato de usuario inválido ('$cuenta')."
            }
            continue
        }

        try {
            $adUser = if ($null -ne $GetUserCommand) {
                & $GetUserCommand $cuenta
            } else {
                Get-ADUser -Identity $cuenta -Properties SamAccountName, Name, DisplayName, Enabled, Description, DistinguishedName -ErrorAction Stop
            }

            if ($null -eq $adUser) {
                $failedCount++
                $results += [PSCustomObject]@{
                    username = $cuenta
                    success  = $false
                    message  = "La cuenta '$cuenta' no fue encontrada en Active Directory."
                }
                continue
            }

            if ($normalizedProcess -eq 'Vacaciones') {
                if ($null -ne $DisableAccountCommand) {
                    & $DisableAccountCommand $cuenta
                } else {
                    Disable-ADAccount -Identity $cuenta -ErrorAction Stop
                }

                $processedCount++
                $results += [PSCustomObject]@{
                    username = $cuenta
                    success  = $true
                    message  = "Cuenta '$cuenta' inhabilitada por Vacaciones."
                }
            } elseif ($normalizedProcess -eq 'Paz y Salvo') {
                # Paso 1: Inhabilitar la cuenta
                if ($null -ne $DisableAccountCommand) {
                    & $DisableAccountCommand $cuenta
                } else {
                    Disable-ADAccount -Identity $cuenta -ErrorAction Stop
                }

                # Paso 2: Agregar prefijo '(R) ' al inicio de la descripcion sin duplicar
                $descBase = if ($null -ne $adUser.Description) { [string]$adUser.Description } else { '' }
                $nuevaDescripcion = ''
                if ($descBase -match '^\(R\)\s*') {
                    $nuevaDescripcion = $descBase
                } elseif ([string]::IsNullOrWhiteSpace($descBase)) {
                    $nuevaDescripcion = '(R)'
                } else {
                    $nuevaDescripcion = "(R) $descBase"
                }

                if ($null -ne $SetDescriptionCommand) {
                    & $SetDescriptionCommand $cuenta $nuevaDescripcion
                } else {
                    Set-ADUser -Identity $cuenta -Description $nuevaDescripcion -ErrorAction Stop
                }

                # Paso 3: Mover el objeto al OU de inactivos
                if ($null -ne $MoveObjectCommand) {
                    & $MoveObjectCommand ([string]$adUser.DistinguishedName) $script:InactiveOUDistinguishedName
                } else {
                    $objetoActualAD = Get-ADUser -Identity $cuenta -Properties DistinguishedName -ErrorAction Stop
                    Move-ADObject -Identity $objetoActualAD.DistinguishedName -TargetPath $script:InactiveOUDistinguishedName -ErrorAction Stop
                }

                $processedCount++
                $results += [PSCustomObject]@{
                    username = $cuenta
                    success  = $true
                    message  = "Cuenta '$cuenta' inhabilitada, descripción actualizada a '$nuevaDescripcion' y movida a AL_INACTIVOS."
                }
            }
        } catch {
            $failedCount++
            $results += [PSCustomObject]@{
                username = $cuenta
                success  = $false
                message  = "Fallo al procesar '$cuenta' ($normalizedProcess): $($_.Exception.Message)"
            }
        }
    }

    $overallSuccess = ($processedCount -gt 0 -and $failedCount -eq 0)
    $httpStatus = if ($processedCount -gt 0) { 200 } else { 422 }
    $code = if ($overallSuccess) {
        'BULK_DISABLE_SUCCESS'
    } elseif ($processedCount -gt 0) {
        'BULK_DISABLE_PARTIAL'
    } else {
        'BULK_DISABLE_FAILED'
    }

    $title = if ($overallSuccess) {
        "Inhabilitación masiva exitosa ($normalizedProcess)"
    } elseif ($processedCount -gt 0) {
        "Procesamiento parcial ($normalizedProcess)"
    } else {
        "Error en inhabilitación masiva ($normalizedProcess)"
    }

    $summaryDetails = @($results | ForEach-Object { $_.message })
    $summaryMessage = "Procesados exitosamente: $processedCount | Fallidos: $failedCount. " + ($summaryDetails -join ' ')

    return [PSCustomObject]@{
        httpStatus     = $httpStatus
        success        = $overallSuccess
        code           = $code
        title          = $title
        message        = $summaryMessage
        results        = $results
        processedCount = $processedCount
        failedCount    = $failedCount
    }
}

function Invoke-UnlockApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$UnlockAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                user    = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                user    = $null
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                user    = $null
            }
        }
    }

    $usernameProp = $parsed.PSObject.Properties['username']
    if ($null -eq $usernameProp -or $null -eq $usernameProp.Value) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_USERNAME'
                title   = 'Usuario requerido'
                message = 'Debe proporcionar el campo username en la solicitud.'
                user    = $null
            }
        }
    }

    $username = [string]$usernameProp.Value
    $result = Invoke-UserUnlock -Username $username -GetUserCommand $GetUserCommand -UnlockAccountCommand $UnlockAccountCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success = $result.success
            code    = $result.code
            title   = $result.title
            message = $result.message
            user    = $result.user
        }
    }
}

function Invoke-UserStatusApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$GetUserCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                user    = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                user    = $null
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                user    = $null
            }
        }
    }

    $usernameProp = $parsed.PSObject.Properties['username']
    if ($null -eq $usernameProp -or $null -eq $usernameProp.Value) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_USERNAME'
                title   = 'Usuario requerido'
                message = 'Debe proporcionar el campo username en la solicitud.'
                user    = $null
            }
        }
    }

    $username = [string]$usernameProp.Value
    $result = Invoke-UserStatusCheck -Username $username -GetUserCommand $GetUserCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success = $result.success
            code    = $result.code
            title   = $result.title
            message = $result.message
            user    = $result.user
        }
    }
}

function Invoke-PasswordResetApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$SetPasswordCommand = $null,
        [scriptblock]$SetChangeAtLogonCommand = $null,
        [scriptblock]$UnlockAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                user    = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                user    = $null
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                user    = $null
            }
        }
    }

    $usernameProp = $parsed.PSObject.Properties['username']
    if ($null -eq $usernameProp -or $null -eq $usernameProp.Value) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_USERNAME'
                title   = 'Usuario requerido'
                message = 'Debe proporcionar el campo username en la solicitud.'
                user    = $null
            }
        }
    }

    $newPassProp = $parsed.PSObject.Properties['newPassword']
    $confirmPassProp = $parsed.PSObject.Properties['confirmPassword']
    $newPassword = if ($null -ne $newPassProp -and $null -ne $newPassProp.Value) { [string]$newPassProp.Value } else { '' }
    $confirmPassword = if ($null -ne $confirmPassProp -and $null -ne $confirmPassProp.Value) { [string]$confirmPassProp.Value } else { '' }

    $changeAtLogonProp = $parsed.PSObject.Properties['changePasswordAtLogon']
    $changePasswordAtLogon = if ($null -ne $changeAtLogonProp -and $null -ne $changeAtLogonProp.Value) {
        [bool]$changeAtLogonProp.Value
    } else {
        $true
    }

    $unlockProp = $parsed.PSObject.Properties['unlockAccount']
    $unlockAccount = if ($null -ne $unlockProp -and $null -ne $unlockProp.Value) {
        [bool]$unlockProp.Value
    } else {
        $false
    }

    $result = Invoke-UserPasswordReset `
        -Username ([string]$usernameProp.Value) `
        -NewPassword $newPassword `
        -ConfirmPassword $confirmPassword `
        -ChangePasswordAtLogon $changePasswordAtLogon `
        -UnlockAccount $unlockAccount `
        -GetUserCommand $GetUserCommand `
        -SetPasswordCommand $SetPasswordCommand `
        -SetChangeAtLogonCommand $SetChangeAtLogonCommand `
        -UnlockAccountCommand $UnlockAccountCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success = $result.success
            code    = $result.code
            title   = $result.title
            message = $result.message
            user    = $result.user
        }
    }
}

function Invoke-BulkPreviewApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$SearchUsersCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'FORBIDDEN'
                title         = 'Acceso denegado'
                message       = $SessionInfo.message
                users         = @()
                unmatchedRows = @()
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'INVALID_PAYLOAD'
                title         = 'Solicitud inválida'
                message       = 'El cuerpo de la petición no puede estar vacío.'
                users         = @()
                unmatchedRows = @()
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'INVALID_JSON'
                title         = 'Formato JSON inválido'
                message       = 'El cuerpo de la petición no contiene un formato JSON válido.'
                users         = @()
                unmatchedRows = @()
            }
        }
    }

    $csvProp = $parsed.PSObject.Properties['csvContent']
    $xlsxProp = $parsed.PSObject.Properties['xlsxBase64']

    $csvVal = if ($null -ne $csvProp -and $null -ne $csvProp.Value) { [string]$csvProp.Value } else { '' }
    $xlsxVal = if ($null -ne $xlsxProp -and $null -ne $xlsxProp.Value) { [string]$xlsxProp.Value } else { '' }

    if (($null -eq $csvProp -or $null -eq $csvProp.Value) -and ($null -eq $xlsxProp -or $null -eq $xlsxProp.Value)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'MISSING_CSV_CONTENT'
                title         = 'Archivo requerido'
                message       = 'Debe proporcionar el contenido del archivo CSV o XLSX en la solicitud.'
                users         = @()
                unmatchedRows = @()
            }
        }
    }

    $result = Invoke-BulkDisablePreview -CsvContent $csvVal -XlsxBase64 $xlsxVal -SearchUsersCommand $SearchUsersCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success       = $result.success
            code          = $result.code
            title         = $result.title
            message       = $result.message
            users         = $result.users
            unmatchedRows = $result.unmatchedRows
        }
    }
}

function Invoke-BulkExecuteApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$SetDescriptionCommand = $null,
        [scriptblock]$MoveObjectCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success        = $false
                code           = 'FORBIDDEN'
                title          = 'Acceso denegado'
                message        = $SessionInfo.message
                results        = @()
                processedCount = 0
                failedCount    = 0
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success        = $false
                code           = 'INVALID_PAYLOAD'
                title          = 'Solicitud inválida'
                message        = 'El cuerpo de la petición no puede estar vacío.'
                results        = @()
                processedCount = 0
                failedCount    = 0
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success        = $false
                code           = 'INVALID_JSON'
                title          = 'Formato JSON inválido'
                message        = 'El cuerpo de la petición no contiene un formato JSON válido.'
                results        = @()
                processedCount = 0
                failedCount    = 0
            }
        }
    }

    $processProp = $parsed.PSObject.Properties['processType']
    $usersProp = $parsed.PSObject.Properties['usernames']

    $processType = if ($null -ne $processProp -and $null -ne $processProp.Value) { [string]$processProp.Value } else { '' }
    $usernames = @()
    if ($null -ne $usersProp -and $null -ne $usersProp.Value) {
        $usernames = @($usersProp.Value | ForEach-Object { [string]$_ })
    }

    $result = Invoke-BulkDisableExecute `
        -ProcessType $processType `
        -Usernames $usernames `
        -GetUserCommand $GetUserCommand `
        -DisableAccountCommand $DisableAccountCommand `
        -SetDescriptionCommand $SetDescriptionCommand `
        -MoveObjectCommand $MoveObjectCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success        = $result.success
            code           = $result.code
            title          = $result.title
            message        = $result.message
            results        = $result.results
            processedCount = $result.processedCount
            failedCount    = $result.failedCount
        }
    }
}


# =============================================================================
# Modulo 3: Vacaciones Programadas (Inhabilitacion y Reactivacion Automatica)
# =============================================================================

function ConvertTo-IsoDateString {
    param(
        [AllowEmptyString()]
        [string]$RawDate = ''
    )

    if ([string]::IsNullOrWhiteSpace($RawDate)) {
        return ''
    }

    $clean = ($RawDate.Trim() -replace '\s+', ' ')
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $styles = [System.Globalization.DateTimeStyles]::None
    $parsed = [DateTime]::MinValue

    # 1. Serial numerico de Excel (OADate, ej. 46335 -> 2026-11-09)
    $numericVal = 0.0
    if ([double]::TryParse($clean, [System.Globalization.NumberStyles]::Float, $culture, [ref]$numericVal)) {
        if ($numericVal -ge 20000 -and $numericVal -le 90000) {
            try {
                return ([DateTime]::FromOADate($numericVal)).ToString('yyyy-MM-dd', $culture)
            } catch {
                return ''
            }
        }
    }

    # 2. Extraer porcion de fecha si viene acompanada de hora (ej. "9/11/2026 0:00:00" o "2026-11-09T00:00:00")
    $dateToken = $clean
    if ($dateToken -match '^(\d{4}-\d{2}-\d{2})[T\s]') {
        $dateToken = $Matches[1]
    } elseif ($dateToken -match '^(\d{1,2}[/-]\d{1,2}[/-]\d{4})\s+') {
        $dateToken = $Matches[1]
    }

    # 3. Formatos exactos admitidos (priorizando ISO yyyy-MM-dd y formato latino d/M/yyyy)
    $formats = @(
        'yyyy-MM-dd',
        'yyyy/MM/dd',
        'd/M/yyyy',
        'dd/MM/yyyy',
        'd/MM/yyyy',
        'dd/M/yyyy',
        'd-M-yyyy',
        'dd-MM-yyyy',
        'd-MM-yyyy',
        'dd-M-yyyy'
    )

    foreach ($fmt in $formats) {
        if ([DateTime]::TryParseExact($dateToken, $fmt, $culture, $styles, [ref]$parsed)) {
            return $parsed.ToString('yyyy-MM-dd', $culture)
        }
    }

    return ''
}

function Get-VacationReactivationDate {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FechaFinIso
    )

    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $dt = [DateTime]::ParseExact($FechaFinIso.Trim(), 'yyyy-MM-dd', $culture)
    return $dt.AddDays(1).ToString('yyyy-MM-dd', $culture)
}

function Get-VacationRecordsFromMatrix {
    param(
        [AllowEmptyCollection()]
        [object[]]$Rows
    )

    if ($null -eq $Rows -or $Rows.Count -eq 0) {
        return [PSCustomObject]@{
            FoundHeaders    = $false
            DetectedHeaders = @()
            Records         = @()
        }
    }

    $inicioAliases = @('FECHA INICIO DISFRUTE', 'FECHA INICIO', 'FECHA DE INICIO', 'INICIO DISFRUTE', 'FECHAINICIO')
    $finAliases = @('FECHA FIN DISFRUTE', 'FECHA FIN', 'FECHA DE FIN', 'FIN DISFRUTE', 'FECHAFIN')

    $headerRowIndex = -1
    $nombreColIdx = -1
    $apellidoColIdx = -1
    $inicioColIdx = -1
    $finColIdx = -1
    $detectedSample = @()

    for ($r = 0; $r -lt $Rows.Count; $r++) {
        $row = @($Rows[$r])
        if ($row.Count -eq 0) {
            continue
        }

        $tempNom = -1
        $tempApe = -1
        $tempIni = -1
        $tempFin = -1
        $nonEmptyCells = @()

        for ($c = 0; $c -lt $row.Count; $c++) {
            $cellVal = if ($null -ne $row[$c]) { [string]$row[$c] } else { '' }
            # Normaliza saltos de linea ("FECHA INICIO\nDISFRUTE"), tildes y espacios multiples
            $normHeader = (ConvertTo-NormalizedADSearchText -InputText $cellVal).Trim().ToUpperInvariant()

            if (-not [string]::IsNullOrWhiteSpace($normHeader)) {
                $nonEmptyCells += $normHeader
            }

            if ($tempNom -lt 0 -and $normHeader -eq 'NOMBRE') {
                $tempNom = $c
            } elseif ($tempApe -lt 0 -and $normHeader -eq 'APELLIDO') {
                $tempApe = $c
            } elseif ($tempIni -lt 0 -and ($normHeader -in $inicioAliases)) {
                $tempIni = $c
            } elseif ($tempFin -lt 0 -and ($normHeader -in $finAliases)) {
                $tempFin = $c
            }

            if ($tempNom -ge 0 -and $tempApe -ge 0 -and $tempIni -ge 0 -and $tempFin -ge 0) {
                break
            }
        }

        if ($detectedSample.Count -eq 0 -and $nonEmptyCells.Count -gt 0) {
            $detectedSample = $nonEmptyCells
        }

        if ($tempNom -ge 0 -and $tempApe -ge 0 -and $tempIni -ge 0 -and $tempFin -ge 0) {
            $headerRowIndex = $r
            $nombreColIdx = $tempNom
            $apellidoColIdx = $tempApe
            $inicioColIdx = $tempIni
            $finColIdx = $tempFin
            break
        }
    }

    if ($headerRowIndex -lt 0) {
        return [PSCustomObject]@{
            FoundHeaders    = $false
            DetectedHeaders = $detectedSample
            Records         = @()
        }
    }

    $records = New-Object System.Collections.Generic.List[object]

    for ($r = ($headerRowIndex + 1); $r -lt $Rows.Count; $r++) {
        $row = @($Rows[$r])

        $rawNom = if ($nombreColIdx -lt $row.Count -and $null -ne $row[$nombreColIdx]) { [string]$row[$nombreColIdx] } else { '' }
        $rawApe = if ($apellidoColIdx -lt $row.Count -and $null -ne $row[$apellidoColIdx]) { [string]$row[$apellidoColIdx] } else { '' }
        $rawIni = if ($inicioColIdx -lt $row.Count -and $null -ne $row[$inicioColIdx]) { [string]$row[$inicioColIdx] } else { '' }
        $rawFin = if ($finColIdx -lt $row.Count -and $null -ne $row[$finColIdx]) { [string]$row[$finColIdx] } else { '' }

        $nom = $rawNom.Trim()
        $ape = $rawApe.Trim()
        if ($nom -in @('NaN', '0', 'N/A')) { $nom = '' }
        if ($ape -in @('NaN', '0', 'N/A')) { $ape = '' }

        if ([string]::IsNullOrWhiteSpace($nom) -and [string]::IsNullOrWhiteSpace($ape)) {
            if ($records.Count -gt 0) {
                break
            }
            continue
        }

        $isoInicio = ConvertTo-IsoDateString -RawDate $rawIni
        $isoFin = ConvertTo-IsoDateString -RawDate $rawFin

        [void]$records.Add([PSCustomObject]@{
            RowNumber      = ($r + 1)
            Nombre         = $nom
            Apellido       = $ape
            FechaInicioRaw = $rawIni.Trim()
            FechaFinRaw    = $rawFin.Trim()
            FechaInicio    = $isoInicio
            FechaFin       = $isoFin
        })
    }

    return [PSCustomObject]@{
        FoundHeaders    = $true
        DetectedHeaders = @('NOMBRE', 'APELLIDO', 'FECHA INICIO DISFRUTE', 'FECHA FIN DISFRUTE')
        Records         = $records.ToArray()
    }
}

function Search-ADActiveUsersCascade {
    param(
        [AllowEmptyString()]
        [string]$NombreOriginal = '',
        [AllowEmptyString()]
        [string]$ApellidoOriginal = '',
        [scriptblock]$SearchUsersCommand = $null
    )

    $nombreNorm = ConvertTo-NormalizedADSearchText -InputText $NombreOriginal
    $apellidoNorm = ConvertTo-NormalizedADSearchText -InputText $ApellidoOriginal

    $nombreTokens = @($nombreNorm -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $apellidoTokens = @($apellidoNorm -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    $primerNombre = if ($nombreTokens.Count -gt 0) { $nombreTokens[0] } else { $nombreNorm }
    $primerApellido = if ($apellidoTokens.Count -gt 0) { $apellidoTokens[0] } else { $apellidoNorm }
    $isCompound = ($primerNombre -ne $nombreNorm) -or ($primerApellido -ne $apellidoNorm)

    $matchesAD = @()
    $matchLevel = 'SinCoincidencia'

    if ($null -ne $SearchUsersCommand) {
        # Nivel 1: GivenName y Surname completos
        $matchesAD = @(& $SearchUsersCommand $nombreNorm $apellidoNorm 'Nivel1' | Where-Object { $null -ne $_ -and [bool]$_.Enabled })
        if ($matchesAD.Count -gt 0) {
            $matchLevel = 'Nivel1'
        }

        # Nivel 2: Primer nombre + primer apellido (para nombres/apellidos compuestos)
        if ($matchesAD.Count -eq 0 -and $isCompound) {
            $matchesAD = @(& $SearchUsersCommand $primerNombre $primerApellido 'Nivel2' | Where-Object { $null -ne $_ -and [bool]$_.Enabled })
            if ($matchesAD.Count -gt 0) {
                $matchLevel = 'Nivel2'
            }
        }

        # Nivel 3: Respaldo por Name / DisplayName
        if ($matchesAD.Count -eq 0) {
            $matchesAD = @(& $SearchUsersCommand $nombreNorm $apellidoNorm 'Nivel3' | Where-Object { $null -ne $_ -and [bool]$_.Enabled })
            if ($matchesAD.Count -eq 0 -and $isCompound) {
                $matchesAD = @(& $SearchUsersCommand $primerNombre $primerApellido 'Nivel3' | Where-Object { $null -ne $_ -and [bool]$_.Enabled })
            }
            if ($matchesAD.Count -gt 0) {
                $matchLevel = 'Nivel3'
            }
        }
    } else {
        Initialize-ADModule

        $safeNombre = $nombreNorm -replace "'", "''"
        $safeApellido = $apellidoNorm -replace "'", "''"
        $safePrimerNombre = $primerNombre -replace "'", "''"
        $safePrimerApellido = $primerApellido -replace "'", "''"

        # Nivel 1: GivenName y Surname completos (normalizados sin tildes/Ñ)
        $filterNivel1 = "Enabled -eq '$true' -and GivenName -like '*$safeNombre*' -and Surname -like '*$safeApellido*'"
        $matchesAD = @(Get-ADUser -Filter $filterNivel1 -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })

        $hasOriginalVariant = ($NombreOriginal -ne $nombreNorm -or $ApellidoOriginal -ne $apellidoNorm) -and (-not $NombreOriginal.Contains([char]0xFFFD)) -and (-not $ApellidoOriginal.Contains([char]0xFFFD))
        if ($matchesAD.Count -eq 0 -and $hasOriginalVariant) {
            $safeOrigNom = $NombreOriginal -replace "'", "''"
            $safeOrigApe = $ApellidoOriginal -replace "'", "''"
            $filterNivel1Orig = "Enabled -eq '$true' -and GivenName -like '*$safeOrigNom*' -and Surname -like '*$safeOrigApe*'"
            $matchesAD = @(Get-ADUser -Filter $filterNivel1Orig -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })
        }

        if ($matchesAD.Count -gt 0) {
            $matchLevel = 'Nivel1'
        }

        # Nivel 2: Primer nombre + primer apellido (para nombres/apellidos compuestos)
        if ($matchesAD.Count -eq 0 -and $isCompound) {
            $filterNivel2 = "Enabled -eq '$true' -and GivenName -like '*$safePrimerNombre*' -and Surname -like '*$safePrimerApellido*'"
            $matchesAD = @(Get-ADUser -Filter $filterNivel2 -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })
            if ($matchesAD.Count -eq 0 -and $hasOriginalVariant) {
                $origNomTokens = @($NombreOriginal.Trim() -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $origApeTokens = @($ApellidoOriginal.Trim() -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $safeOrigPrimerNom = ((if ($origNomTokens.Count -gt 0) { $origNomTokens[0] } else { $NombreOriginal }) -replace "'", "''")
                $safeOrigPrimerApe = ((if ($origApeTokens.Count -gt 0) { $origApeTokens[0] } else { $ApellidoOriginal }) -replace "'", "''")
                $filterNivel2Orig = "Enabled -eq '$true' -and GivenName -like '*$safeOrigPrimerNom*' -and Surname -like '*$safeOrigPrimerApe*'"
                $matchesAD = @(Get-ADUser -Filter $filterNivel2Orig -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })
            }
            if ($matchesAD.Count -gt 0) {
                $matchLevel = 'Nivel2'
            }
        }

        # Nivel 3: Respaldo por Name / DisplayName / SamAccountName
        if ($matchesAD.Count -eq 0) {
            $filterNivel3 = "Enabled -eq '$true' -and (Name -like '*$safeNombre*$safeApellido*' -or DisplayName -like '*$safeNombre*$safeApellido*' -or SamAccountName -like '*$safeNombre*$safeApellido*')"
            $matchesAD = @(Get-ADUser -Filter $filterNivel3 -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })

            if ($matchesAD.Count -eq 0 -and $isCompound) {
                $filterNivel3Comp = "Enabled -eq '$true' -and (Name -like '*$safePrimerNombre*$safePrimerApellido*' -or DisplayName -like '*$safePrimerNombre*$safePrimerApellido*' -or SamAccountName -like '*$safePrimerNombre*$safePrimerApellido*')"
                $matchesAD = @(Get-ADUser -Filter $filterNivel3Comp -Properties SamAccountName, Name, DisplayName, GivenName, Surname, Enabled, Description, DistinguishedName -ErrorAction Stop | Where-Object { [bool]$_.Enabled })
            }

            if ($matchesAD.Count -gt 0) {
                $matchLevel = 'Nivel3'
            }
        }
    }

    # Deduplicar candidatos por SamAccountName
    $deduped = New-Object System.Collections.Generic.List[object]
    $seen = @{}

    foreach ($adUser in $matchesAD) {
        if ($null -eq $adUser -or [string]::IsNullOrWhiteSpace($adUser.SamAccountName)) {
            continue
        }
        $key = ([string]$adUser.SamAccountName).Trim().ToLowerInvariant()
        if ($seen.ContainsKey($key)) {
            continue
        }
        $seen[$key] = $true
        [void]$deduped.Add($adUser)
    }

    return [PSCustomObject]@{
        MatchLevel = $matchLevel
        Users      = $deduped.ToArray()
    }
}

function Test-ADUserRetiredSafeguard {
    param(
        [Parameter(Mandatory = $true)]
        [object]$AdUser
    )

    $dn = if ($null -ne $AdUser.DistinguishedName) { [string]$AdUser.DistinguishedName } else { '' }
    $parentOU = $dn -replace '^CN=[^,]+,', ''
    $inInactiveOU = ($parentOU -ieq $script:InactiveOUDistinguishedName) -or ($dn -like "*,$($script:InactiveOUDistinguishedName)")

    $desc = if ($null -ne $AdUser.Description) { ([string]$AdUser.Description).TrimStart() } else { '' }
    $hasRetiredPrefix = ($desc -match '^\(R\)')

    $reasons = @()
    if ($inInactiveOU) {
        $reasons += "cuenta ubicada en OU AL_INACTIVOS"
    }
    if ($hasRetiredPrefix) {
        $reasons += "descripcion inicia con '(R)'"
    }

    return [PSCustomObject]@{
        IsRetired        = ($inInactiveOU -or $hasRetiredPrefix)
        InInactiveOU     = $inInactiveOU
        HasRetiredPrefix = $hasRetiredPrefix
        Reason           = ($reasons -join ' y ')
    }
}

function Write-VacationLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [string]$Level = 'INFO',
        [string]$LogPath = ''
    )

    $targetLog = if ([string]::IsNullOrWhiteSpace($LogPath)) { $script:DefaultVacationsLogPath } else { $LogPath }
    $logDir = Split-Path -Parent $targetLog
    if (-not [string]::IsNullOrWhiteSpace($logDir) -and (-not (Test-Path -Path $logDir))) {
        New-Item -Path $logDir -ItemType Directory -Force | Out-Null
    }

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$timestamp] [$Level] $Message"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($targetLog, $line + [Environment]::NewLine, $utf8NoBom)
}

function Get-VacationLogTail {
    param(
        [int]$MaxLines = 80,
        [string]$LogPath = ''
    )

    $targetLog = if ([string]::IsNullOrWhiteSpace($LogPath)) { $script:DefaultVacationsLogPath } else { $LogPath }
    if (-not (Test-Path -Path $targetLog -PathType Leaf)) {
        return @()
    }

    try {
        # Leer con System.IO.File para obtener strings puros sin NoteProperties de PowerShell (PSPath/PSDrive/PSProvider) que inflan ConvertTo-Json
        $allLines = [System.IO.File]::ReadAllLines($targetLog, [System.Text.Encoding]::UTF8)
        if ($null -eq $allLines -or $allLines.Length -eq 0) {
            return @()
        }
        $startIndex = [Math]::Max(0, $allLines.Length - $MaxLines)
        $tailList = New-Object System.Collections.Generic.List[string]
        for ($i = $startIndex; $i -lt $allLines.Length; $i++) {
            [void]$tailList.Add([string]$allLines[$i])
        }
        return $tailList.ToArray()
    } catch {
        return @()
    }
}

function Get-VacationScheduleStore {
    param(
        [string]$StorePath = ''
    )

    $targetStore = if ([string]::IsNullOrWhiteSpace($StorePath)) { $script:DefaultVacationsStorePath } else { $StorePath }
    $storeDir = Split-Path -Parent $targetStore
    if (-not [string]::IsNullOrWhiteSpace($storeDir) -and (-not (Test-Path -Path $storeDir))) {
        New-Item -Path $storeDir -ItemType Directory -Force | Out-Null
    }

    if (-not (Test-Path -Path $targetStore -PathType Leaf)) {
        return @()
    }

    $rawJson = [System.IO.File]::ReadAllText($targetStore, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($rawJson)) {
        return @()
    }

    $parsed = $rawJson | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $parsed) {
        return @()
    }

    return @($parsed)
}

function Save-VacationScheduleStore {
    param(
        [AllowEmptyCollection()]
        [object[]]$Entries = @(),
        [string]$StorePath = ''
    )

    $targetStore = if ([string]::IsNullOrWhiteSpace($StorePath)) { $script:DefaultVacationsStorePath } else { $StorePath }
    $storeDir = Split-Path -Parent $targetStore
    if (-not [string]::IsNullOrWhiteSpace($storeDir) -and (-not (Test-Path -Path $storeDir))) {
        New-Item -Path $storeDir -ItemType Directory -Force | Out-Null
    }

    $list = @($Entries)
    $jsonText = if ($list.Count -eq 0) {
        '[]'
    } else {
        ConvertTo-Json -InputObject $list -Depth 6
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tempPath = "$targetStore.tmp"
    [System.IO.File]::WriteAllText($tempPath, $jsonText, $utf8NoBom)
    Move-Item -Path $tempPath -Destination $targetStore -Force
}

function Invoke-VacationPreview {
    param(
        [AllowEmptyString()]
        [string]$CsvContent = '',
        [AllowEmptyString()]
        [string]$XlsxBase64 = '',
        [scriptblock]$SearchUsersCommand = $null
    )

    $hasCsv = -not [string]::IsNullOrWhiteSpace($CsvContent)
    $hasXlsx = -not [string]::IsNullOrWhiteSpace($XlsxBase64)

    if (-not $hasCsv -and -not $hasXlsx) {
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'EMPTY_FILE'
            title         = 'Archivo vacío'
            message       = 'El archivo seleccionado está vacío.'
            items         = @()
            unmatchedRows = @()
        }
    }

    $tableExtract = $null

    if ($hasXlsx) {
        try {
            $sheets = ConvertFrom-XlsxBase64ToSheetsMatrix -XlsxBase64 $XlsxBase64 -ReadAllColumns
            foreach ($sheetRows in $sheets) {
                $candidate = Get-VacationRecordsFromMatrix -Rows $sheetRows
                if ($null -eq $tableExtract) {
                    $tableExtract = $candidate
                }
                if ($candidate.FoundHeaders) {
                    $tableExtract = $candidate
                    break
                }
            }
        } catch {
            return [PSCustomObject]@{
                httpStatus    = 400
                success       = $false
                code          = 'INVALID_FILE_FORMAT'
                title         = 'Error de formato Excel (.xlsx)'
                message       = "No fue posible procesar el archivo Excel (.xlsx): $($_.Exception.Message)"
                items         = @()
                unmatchedRows = @()
            }
        }
    } else {
        try {
            $matrix = ConvertFrom-CsvToMatrix -CsvText $CsvContent
            if ($null -eq $matrix -or $matrix.Count -eq 0) {
                return [PSCustomObject]@{
                    httpStatus    = 400
                    success       = $false
                    code          = 'EMPTY_FILE'
                    title         = 'Archivo vacío'
                    message       = 'El archivo no contiene líneas válidas.'
                    items         = @()
                    unmatchedRows = @()
                }
            }
            $tableExtract = Get-VacationRecordsFromMatrix -Rows $matrix
        } catch {
            return [PSCustomObject]@{
                httpStatus    = 400
                success       = $false
                code          = 'INVALID_FILE_FORMAT'
                title         = 'Error de formato CSV'
                message       = "No fue posible procesar el archivo CSV: $($_.Exception.Message)"
                items         = @()
                unmatchedRows = @()
            }
        }
    }

    if ($null -eq $tableExtract -or (-not $tableExtract.FoundHeaders)) {
        $detectedList = if ($null -ne $tableExtract -and $tableExtract.DetectedHeaders.Count -gt 0) {
            ($tableExtract.DetectedHeaders -join ', ')
        } else {
            'Ninguna'
        }
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'INVALID_VACATION_HEADERS'
            title         = 'Columnas requeridas faltantes'
            message       = "El archivo debe contener las columnas 'NOMBRE', 'APELLIDO', 'FECHA INICIO DISFRUTE' y 'FECHA FIN DISFRUTE'. Columnas detectadas: $detectedList"
            items         = @()
            unmatchedRows = @()
        }
    }

    $extractedRecords = @($tableExtract.Records)
    if ($extractedRecords.Count -eq 0) {
        return [PSCustomObject]@{
            httpStatus    = 400
            success       = $false
            code          = 'EMPTY_VACATION_ROWS'
            title         = 'Sin filas de datos'
            message       = 'El archivo no contiene registros de colaboradores debajo de los encabezados.'
            items         = @()
            unmatchedRows = @()
        }
    }

    $items = New-Object System.Collections.Generic.List[object]
    $unmatchedRows = New-Object System.Collections.Generic.List[string]

    try {
        foreach ($rec in $extractedRecords) {
            $searchResult = Search-ADActiveUsersCascade `
                -NombreOriginal $rec.Nombre `
                -ApellidoOriginal $rec.Apellido `
                -SearchUsersCommand $SearchUsersCommand

            $candidates = New-Object System.Collections.Generic.List[object]
            foreach ($adUser in $searchResult.Users) {
                $displayGiven = if (-not [string]::IsNullOrWhiteSpace($adUser.GivenName)) { [string]$adUser.GivenName } else { $rec.Nombre }
                $displaySurname = if (-not [string]::IsNullOrWhiteSpace($adUser.Surname)) { [string]$adUser.Surname } else { $rec.Apellido }
                $displayFull = if (-not [string]::IsNullOrWhiteSpace($adUser.DisplayName)) {
                    [string]$adUser.DisplayName
                } elseif (-not [string]::IsNullOrWhiteSpace($adUser.Name)) {
                    [string]$adUser.Name
                } else {
                    ("$displayGiven $displaySurname").Trim()
                }
                $descText = if ($null -ne $adUser.Description) { [string]$adUser.Description } else { '' }

                [void]$candidates.Add([PSCustomObject]@{
                    samAccountName = [string]$adUser.SamAccountName
                    nombre         = $displayGiven
                    apellido       = $displaySurname
                    nombreCompleto = $displayFull
                    estado         = 'Activo'
                    descripcion    = $descText
                })
            }

            if ($candidates.Count -eq 0) {
                $label = ("$($rec.Nombre) $($rec.Apellido)").Trim()
                if (-not $unmatchedRows.Contains($label)) {
                    [void]$unmatchedRows.Add($label)
                }
                continue
            }

            $dateError = ''
            $fechaReactivacion = ''
            if ([string]::IsNullOrWhiteSpace($rec.FechaInicio) -or [string]::IsNullOrWhiteSpace($rec.FechaFin)) {
                $dateError = "No se pudo interpretar una o ambas fechas (Inicio: '$($rec.FechaInicioRaw)', Fin: '$($rec.FechaFinRaw)'). Ajuste manualmente."
            } elseif ($rec.FechaFin -lt $rec.FechaInicio) {
                $dateError = "La fecha fin ($($rec.FechaFin)) es anterior a la fecha inicio ($($rec.FechaInicio))."
            } else {
                $fechaReactivacion = Get-VacationReactivationDate -FechaFinIso $rec.FechaFin
            }

            [void]$items.Add([PSCustomObject]@{
                rowNumber         = $rec.RowNumber
                nombreArchivo     = $rec.Nombre
                apellidoArchivo   = $rec.Apellido
                fechaInicio       = $rec.FechaInicio
                fechaFin          = $rec.FechaFin
                fechaReactivacion = $fechaReactivacion
                dateError         = $dateError
                matchLevel        = $searchResult.MatchLevel
                candidates        = $candidates.ToArray()
            })
        }

        if ($items.Count -eq 0) {
            return [PSCustomObject]@{
                httpStatus    = 404
                success       = $false
                code          = 'NO_ACTIVE_USERS_FOUND'
                title         = 'Sin coincidencias activas'
                message       = 'No se encontraron usuarios activos en el Directorio Activo para las filas del archivo.'
                items         = @()
                unmatchedRows = $unmatchedRows.ToArray()
            }
        }

        return [PSCustomObject]@{
            httpStatus    = 200
            success       = $true
            code          = 'VACATION_PREVIEW_READY'
            title         = 'Análisis de vacaciones completado'
            message       = "Se encontraron coincidencias activas para $($items.Count) registro(s) del archivo."
            items         = $items.ToArray()
            unmatchedRows = $unmatchedRows.ToArray()
        }
    } catch {
        return [PSCustomObject]@{
            httpStatus    = 500
            success       = $false
            code          = 'AD_SEARCH_ERROR'
            title         = 'Error al consultar Active Directory'
            message       = "Ocurrió un error al buscar usuarios de vacaciones: $($_.Exception.Message)"
            items         = @()
            unmatchedRows = @()
        }
    }
}

function Add-VacationScheduleEntries {
    param(
        [AllowEmptyCollection()]
        [object[]]$EntriesToAdd = @(),
        [string]$StorePath = '',
        [string]$LogPath = ''
    )

    if ($null -eq $EntriesToAdd -or $EntriesToAdd.Count -eq 0) {
        return [PSCustomObject]@{
            httpStatus      = 400
            success         = $false
            code            = 'NO_ENTRIES_SELECTED'
            title           = 'Sin registros seleccionados'
            message         = 'Debe seleccionar al menos un colaborador para programar sus vacaciones.'
            addedCount      = 0
            duplicateCount  = 0
            invalidCount    = 0
            addedEntries    = @()
            skippedMessages = @()
        }
    }

    $existingList = New-Object System.Collections.Generic.List[object]
    foreach ($item in (Get-VacationScheduleStore -StorePath $StorePath)) {
        [void]$existingList.Add($item)
    }

    $addedEntries = New-Object System.Collections.Generic.List[object]
    $skippedMessages = New-Object System.Collections.Generic.List[string]
    $duplicateCount = 0
    $invalidCount = 0
    $nowStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

    foreach ($rawEntry in $EntriesToAdd) {
        $samProp = $rawEntry.PSObject.Properties['samAccountName']
        $nomProp = $rawEntry.PSObject.Properties['nombreCompleto']
        $iniProp = $rawEntry.PSObject.Properties['fechaInicio']
        $finProp = $rawEntry.PSObject.Properties['fechaFin']

        $sam = if ($null -ne $samProp -and $null -ne $samProp.Value) { ([string]$samProp.Value).Trim().ToLowerInvariant() } else { '' }
        $nombreCompleto = if ($null -ne $nomProp -and $null -ne $nomProp.Value) { ([string]$nomProp.Value).Trim() } else { $sam }
        $rawIni = if ($null -ne $iniProp -and $null -ne $iniProp.Value) { [string]$iniProp.Value } else { '' }
        $rawFin = if ($null -ne $finProp -and $null -ne $finProp.Value) { [string]$finProp.Value } else { '' }

        if (-not (Test-ValidUsernameFormat -Username $sam)) {
            $invalidCount++
            [void]$skippedMessages.Add("Usuario inválido '$sam'.")
            continue
        }

        $isoIni = ConvertTo-IsoDateString -RawDate $rawIni
        $isoFin = ConvertTo-IsoDateString -RawDate $rawFin

        if ([string]::IsNullOrWhiteSpace($isoIni) -or [string]::IsNullOrWhiteSpace($isoFin)) {
            $invalidCount++
            [void]$skippedMessages.Add("Fechas inválidas para '$sam' (Inicio: '$rawIni', Fin: '$rawFin').")
            continue
        }

        if ($isoFin -lt $isoIni) {
            $invalidCount++
            [void]$skippedMessages.Add("La fecha fin ($isoFin) no puede ser anterior a la fecha inicio ($isoIni) para '$sam'.")
            continue
        }

        # Prevenir duplicados activos (Pendiente o EnVacaciones) para el mismo usuario y mismo rango
        $isDuplicate = $false
        foreach ($ex in $existingList) {
            if (($ex.estado -in @('Pendiente', 'EnVacaciones')) -and
                ([string]$ex.samAccountName).Trim().ToLowerInvariant() -eq $sam -and
                [string]$ex.fechaInicio -eq $isoIni -and
                [string]$ex.fechaFin -eq $isoFin) {
                $isDuplicate = $true
                break
            }
        }

        if ($isDuplicate) {
            $duplicateCount++
            [void]$skippedMessages.Add("Duplicado omitido: '$sam' ya tiene una programación activa del $isoIni al $isoFin.")
            continue
        }

        $isoReactivacion = Get-VacationReactivationDate -FechaFinIso $isoFin
        $newRecord = [PSCustomObject]@{
            id                 = [guid]::NewGuid().ToString('N').Substring(0, 12)
            samAccountName     = $sam
            nombreCompleto     = $nombreCompleto
            fechaInicio        = $isoIni
            fechaFin           = $isoFin
            fechaReactivacion  = $isoReactivacion
            estado             = 'Pendiente'
            ultimaAccion       = "Programado el $nowStamp (Inicio: $isoIni, Fin: $isoFin, Reactivación: $isoReactivacion)"
            fechaCreacion      = $nowStamp
            fechaActualizacion = $nowStamp
        }

        [void]$existingList.Add($newRecord)
        [void]$addedEntries.Add($newRecord)
        Write-VacationLog -Level 'INFO' -LogPath $LogPath -Message "Programación registrada: '$sam' ($nombreCompleto) | Inicio: $isoIni | Fin: $isoFin | Reactivación: $isoReactivacion."
    }

    if ($addedEntries.Count -gt 0) {
        Save-VacationScheduleStore -Entries $existingList.ToArray() -StorePath $StorePath
    }

    $overallSuccess = ($addedEntries.Count -gt 0 -or ($duplicateCount -gt 0 -and $invalidCount -eq 0))
    $httpStatus = if ($addedEntries.Count -gt 0) { 200 } elseif ($duplicateCount -gt 0 -and $invalidCount -eq 0) { 200 } else { 400 }

    $summaryParts = @("Programaciones agregadas: $($addedEntries.Count).")
    if ($duplicateCount -gt 0) { $summaryParts += "Duplicados omitidos: $duplicateCount." }
    if ($invalidCount -gt 0) { $summaryParts += "Registros inválidos: $invalidCount." }

    return [PSCustomObject]@{
        httpStatus      = $httpStatus
        success         = $overallSuccess
        code            = if ($addedEntries.Count -gt 0) { 'VACATION_SCHEDULED' } elseif ($duplicateCount -gt 0) { 'VACATION_ALL_DUPLICATES' } else { 'VACATION_SCHEDULE_INVALID' }
        title           = if ($addedEntries.Count -gt 0) { 'Vacaciones programadas correctamente' } elseif ($duplicateCount -gt 0) { 'Sin nuevas programaciones (duplicados)' } else { 'Error al programar vacaciones' }
        message         = ($summaryParts -join ' ')
        addedCount      = $addedEntries.Count
        duplicateCount  = $duplicateCount
        invalidCount    = $invalidCount
        addedEntries    = $addedEntries.ToArray()
        skippedMessages = $skippedMessages.ToArray()
    }
}

function Invoke-VacationScheduleSync {
    param(
        [string]$StorePath = '',
        [string]$LogPath = '',
        [Nullable[DateTime]]$ReferenceDate = $null,
        [string]$Origin = 'Manual',
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    $today = if ($null -ne $ReferenceDate) { ([DateTime]$ReferenceDate).Date } else { (Get-Date).Date }
    $hoyStr = $today.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    $nowStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

    Write-VacationLog -Level 'INFO' -LogPath $LogPath -Message "=== Inicio de barrido de Vacaciones ($Origin) | Fecha de referencia: $hoyStr ==="

    $entries = @(Get-VacationScheduleStore -StorePath $StorePath)
    $disabledCount = 0
    $enabledCount = 0
    $blockedByRetirementCount = 0
    $skippedExpiredCount = 0
    $errorCount = 0
    $alerts = New-Object System.Collections.Generic.List[string]
    $storeModified = $false

    if ($entries.Count -gt 0 -and ($null -eq $GetUserCommand -or $null -eq $DisableAccountCommand -or $null -eq $EnableAccountCommand)) {
        Initialize-ADModule
    }

    foreach ($entry in $entries) {
        $sam = ([string]$entry.samAccountName).Trim()
        $estadoActual = ([string]$entry.estado).Trim()
        $fInicio = ([string]$entry.fechaInicio).Trim()
        $fFin = ([string]$entry.fechaFin).Trim()
        $fReactivacion = if (-not [string]::IsNullOrWhiteSpace($entry.fechaReactivacion)) {
            ([string]$entry.fechaReactivacion).Trim()
        } else {
            Get-VacationReactivationDate -FechaFinIso $fFin
        }

        if ($estadoActual -eq 'Pendiente') {
            # Proteccion contra fechas pasadas: si Hoy > fechaFin, NO inhabilitar
            if ($hoyStr -gt $fFin) {
                $entry.estado = 'OmitidoPorFechaVencida'
                $entry.ultimaAccion = "Omitido el $nowStamp ($Origin): la fecha fin ($fFin) ya venció respecto a $hoyStr. No se inhabilitó la cuenta."
                $entry.fechaActualizacion = $nowStamp
                $skippedExpiredCount++
                $storeModified = $true
                Write-VacationLog -Level 'WARN' -LogPath $LogPath -Message "OmitidoPorFechaVencida: '$sam' (Inicio: $fInicio, Fin: $fFin, Hoy: $hoyStr). No se ejecutó Disable-ADAccount."
                continue
            }

            # Inhabilitar si Hoy >= fechaInicio y Hoy <= fechaFin
            if ($hoyStr -ge $fInicio -and $hoyStr -le $fFin) {
                try {
                    $adUser = if ($null -ne $GetUserCommand) {
                        & $GetUserCommand $sam
                    } else {
                        Get-ADUser -Identity $sam -Properties SamAccountName, DisplayName, Enabled, Description, DistinguishedName -ErrorAction Stop
                    }

                    if ($null -eq $adUser) {
                        $errorCount++
                        $entry.ultimaAccion = "Error el $nowStamp ($Origin): la cuenta '$sam' no existe en Active Directory."
                        $entry.fechaActualizacion = $nowStamp
                        $storeModified = $true
                        Write-VacationLog -Level 'ERROR' -LogPath $LogPath -Message "Inhabilitación fallida: la cuenta '$sam' no fue encontrada en Active Directory."
                        continue
                    }

                    $retireCheck = Test-ADUserRetiredSafeguard -AdUser $adUser
                    if ($retireCheck.IsRetired) {
                        $entry.estado = 'BloqueadoPorRetiro'
                        $entry.ultimaAccion = "Bloqueado el $nowStamp ($Origin): se detectó retiro en AD ($($retireCheck.Reason)). No se procesará como vacaciones."
                        $entry.fechaActualizacion = $nowStamp
                        $blockedByRetirementCount++
                        $storeModified = $true
                        $alertMsg = "ALERTA RETIRO: '$sam' está marcado como retirado ($($retireCheck.Reason)); registro bloqueado."
                        [void]$alerts.Add($alertMsg)
                        Write-VacationLog -Level 'ALERT' -LogPath $LogPath -Message $alertMsg
                        continue
                    }

                    if ($null -ne $DisableAccountCommand) {
                        & $DisableAccountCommand $sam
                    } else {
                        Disable-ADAccount -Identity $sam -ErrorAction Stop
                    }

                    $entry.estado = 'EnVacaciones'
                    $entry.ultimaAccion = "Inhabilitado por vacaciones el $nowStamp ($Origin). Reactivación programada: $fReactivacion."
                    $entry.fechaActualizacion = $nowStamp
                    $disabledCount++
                    $storeModified = $true
                    Write-VacationLog -Level 'ACTION' -LogPath $LogPath -Message "INHABILITADO: '$sam' pasó a EnVacaciones (Inicio: $fInicio, Fin: $fFin, Reactivación: $fReactivacion)."
                } catch {
                    $errorCount++
                    $entry.ultimaAccion = "Error al inhabilitar el $nowStamp ($Origin): $($_.Exception.Message)"
                    $entry.fechaActualizacion = $nowStamp
                    $storeModified = $true
                    Write-VacationLog -Level 'ERROR' -LogPath $LogPath -Message "Error al inhabilitar '$sam': $($_.Exception.Message)"
                }
            }
        } elseif ($estadoActual -eq 'EnVacaciones') {
            # Reactivar si Hoy >= fechaReactivacion (Hoy > fechaFin)
            if ($hoyStr -ge $fReactivacion) {
                try {
                    $adUser = if ($null -ne $GetUserCommand) {
                        & $GetUserCommand $sam
                    } else {
                        Get-ADUser -Identity $sam -Properties SamAccountName, DisplayName, Enabled, Description, DistinguishedName -ErrorAction Stop
                    }

                    if ($null -eq $adUser) {
                        $errorCount++
                        $entry.ultimaAccion = "Error al reactivar el $nowStamp ($Origin): la cuenta '$sam' no existe en Active Directory."
                        $entry.fechaActualizacion = $nowStamp
                        $storeModified = $true
                        Write-VacationLog -Level 'ERROR' -LogPath $LogPath -Message "Reactivación fallida: la cuenta '$sam' no fue encontrada en Active Directory."
                        continue
                    }

                    # SALVAGUARDA CRITICA ANTI-REACTIVACION DE RETIRADOS
                    $retireCheck = Test-ADUserRetiredSafeguard -AdUser $adUser
                    if ($retireCheck.IsRetired) {
                        $entry.estado = 'BloqueadoPorRetiro'
                        $entry.ultimaAccion = "REACTIVACIÓN ABORTADA el $nowStamp ($Origin): cuenta retirada detectada ($($retireCheck.Reason)). No se ejecutó Enable-ADAccount."
                        $entry.fechaActualizacion = $nowStamp
                        $blockedByRetirementCount++
                        $storeModified = $true
                        $alertMsg = "ALERTA CRÍTICA: Se ABORTÓ la reactivación automática de '$sam' por retiro en AD ($($retireCheck.Reason))."
                        [void]$alerts.Add($alertMsg)
                        Write-VacationLog -Level 'ALERT' -LogPath $LogPath -Message $alertMsg
                        continue
                    }

                    if ($null -ne $EnableAccountCommand) {
                        & $EnableAccountCommand $sam
                    } else {
                        Enable-ADAccount -Identity $sam -ErrorAction Stop
                    }

                    $entry.estado = 'Finalizado'
                    $entry.ultimaAccion = "Reactivado automáticamente el $nowStamp ($Origin) al cumplir fecha de regreso ($fReactivacion)."
                    $entry.fechaActualizacion = $nowStamp
                    $enabledCount++
                    $storeModified = $true
                    Write-VacationLog -Level 'ACTION' -LogPath $LogPath -Message "REACTIVADO: '$sam' habilitado en AD y marcado como Finalizado (Fin disfrute: $fFin, Reactivación: $fReactivacion)."
                } catch {
                    $errorCount++
                    $entry.ultimaAccion = "Error al reactivar el $nowStamp ($Origin): $($_.Exception.Message)"
                    $entry.fechaActualizacion = $nowStamp
                    $storeModified = $true
                    Write-VacationLog -Level 'ERROR' -LogPath $LogPath -Message "Error al reactivar '$sam': $($_.Exception.Message)"
                }
            }
        }
    }

    if ($storeModified) {
        Save-VacationScheduleStore -Entries $entries -StorePath $StorePath
    }

    $summaryMessage = "Barrido completado ($hoyStr): Inhabilitados=$disabledCount | Reactivados=$enabledCount | Bloqueados por retiro=$blockedByRetirementCount | Omitidos por fecha vencida=$skippedExpiredCount | Errores=$errorCount."
    Write-VacationLog -Level 'INFO' -LogPath $LogPath -Message "=== Fin de barrido ($Origin): $summaryMessage ==="

    return [PSCustomObject]@{
        httpStatus               = if ($errorCount -eq 0) { 200 } else { 200 }
        success                  = ($errorCount -eq 0)
        code                     = if ($blockedByRetirementCount -gt 0) { 'SYNC_COMPLETED_WITH_ALERTS' } elseif ($errorCount -gt 0) { 'SYNC_COMPLETED_WITH_ERRORS' } else { 'SYNC_COMPLETED' }
        title                    = if ($blockedByRetirementCount -gt 0) { 'Sincronización completada con alertas de retiro' } else { 'Sincronización de vacaciones completada' }
        message                  = $summaryMessage
        referenceDate            = $hoyStr
        disabledCount            = $disabledCount
        enabledCount             = $enabledCount
        blockedByRetirementCount = $blockedByRetirementCount
        skippedExpiredCount      = $skippedExpiredCount
        errorCount               = $errorCount
        alerts                   = $alerts.ToArray()
        entries                  = $entries
        logLines                 = @(Get-VacationLogTail -LogPath $LogPath)
    }
}

function Update-VacationScheduleEntry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EntryId,
        [Parameter(Mandatory = $true)]
        [string]$FechaInicio,
        [Parameter(Mandatory = $true)]
        [string]$FechaFin,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [Nullable[DateTime]]$ReferenceDate = $null,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    $isoIni = ConvertTo-IsoDateString -RawDate $FechaInicio
    $isoFin = ConvertTo-IsoDateString -RawDate $FechaFin

    if ([string]::IsNullOrWhiteSpace($isoIni) -or [string]::IsNullOrWhiteSpace($isoFin)) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'INVALID_DATES'
            title      = 'Fechas inválidas'
            message    = 'Debe proporcionar fechas válidas de inicio y fin (YYYY-MM-DD).'
            entry      = $null
        }
    }

    if ($isoFin -lt $isoIni) {
        return [PSCustomObject]@{
            httpStatus = 400
            success    = $false
            code       = 'INVALID_DATE_RANGE'
            title      = 'Rango de fechas inválido'
            message    = "La fecha fin ($isoFin) no puede ser anterior a la fecha inicio ($isoIni)."
            entry      = $null
        }
    }

    $entries = @(Get-VacationScheduleStore -StorePath $StorePath)
    $target = $entries | Where-Object { [string]$_.id -eq $EntryId.Trim() } | Select-Object -First 1

    if ($null -eq $target) {
        return [PSCustomObject]@{
            httpStatus = 404
            success    = $false
            code       = 'ENTRY_NOT_FOUND'
            title      = 'Registro no encontrado'
            message    = "No se encontró ninguna programación de vacaciones con ID '$EntryId'."
            entry      = $null
        }
    }

    if ($target.estado -in @('Finalizado', 'Cancelado', 'BloqueadoPorRetiro')) {
        return [PSCustomObject]@{
            httpStatus = 422
            success    = $false
            code       = 'ENTRY_NOT_EDITABLE'
            title      = 'Registro no editable'
            message    = "No es posible editar un registro en estado '$($target.estado)'."
            entry      = $target
        }
    }

    $today = if ($null -ne $ReferenceDate) { ([DateTime]$ReferenceDate).Date } else { (Get-Date).Date }
    $hoyStr = $today.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    $nowStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $newReactivacion = Get-VacationReactivationDate -FechaFinIso $isoFin
    $sam = ([string]$target.samAccountName).Trim()
    $estadoPrevio = [string]$target.estado

    $target.fechaInicio = $isoIni
    $target.fechaFin = $isoFin
    $target.fechaReactivacion = $newReactivacion
    $target.fechaActualizacion = $nowStamp

    $extraMessage = ''

    # Si estaba OmitidoPorFechaVencida y ahora tiene fechas vigentes o futuras, vuelve a Pendiente
    if ($estadoPrevio -eq 'OmitidoPorFechaVencida' -and $hoyStr -le $isoFin) {
        $target.estado = 'Pendiente'
    }

    # Si ya estaba EnVacaciones pero las nuevas fechas ya terminaron o se movieron al futuro -> reactivar en AD previa salvaguarda
    if ($estadoPrevio -eq 'EnVacaciones' -and ($hoyStr -ge $newReactivacion -or $hoyStr -lt $isoIni)) {
        try {
            if ($null -eq $GetUserCommand -or $null -eq $EnableAccountCommand) {
                Initialize-ADModule
            }
            $adUser = if ($null -ne $GetUserCommand) {
                & $GetUserCommand $sam
            } else {
                Get-ADUser -Identity $sam -Properties SamAccountName, DisplayName, Enabled, Description, DistinguishedName -ErrorAction Stop
            }

            if ($null -eq $adUser) {
                throw "La cuenta '$sam' no existe en Active Directory."
            }

            $retireCheck = Test-ADUserRetiredSafeguard -AdUser $adUser
            if ($retireCheck.IsRetired) {
                $target.estado = 'BloqueadoPorRetiro'
                $target.ultimaAccion = "REACTIVACIÓN ABORTADA al editar fechas el ${nowStamp}: cuenta retirada ($($retireCheck.Reason))."
                Save-VacationScheduleStore -Entries $entries -StorePath $StorePath
                Write-VacationLog -Level 'ALERT' -LogPath $LogPath -Message "ALERTA RETIRO al editar '$sam': se abortó reactivación ($($retireCheck.Reason))."
                return [PSCustomObject]@{
                    httpStatus = 200
                    success    = $true
                    code       = 'BLOCKED_BY_RETIREMENT'
                    title      = 'Alerta: reactivación bloqueada por retiro'
                    message    = "Se actualizaron las fechas de '$sam', pero se ABORTÓ la reactivación en AD porque la cuenta figura como retirada ($($retireCheck.Reason))."
                    entry      = $target
                }
            }

            if ($null -ne $EnableAccountCommand) {
                & $EnableAccountCommand $sam
            } else {
                Enable-ADAccount -Identity $sam -ErrorAction Stop
            }

            if ($hoyStr -ge $newReactivacion) {
                $target.estado = 'Finalizado'
                $extraMessage = " La cuenta '$sam' fue reactivada inmediatamente en Active Directory y marcada como Finalizado."
            } else {
                $target.estado = 'Pendiente'
                $extraMessage = " La cuenta '$sam' fue reactivada inmediatamente en Active Directory hasta la nueva fecha de inicio ($isoIni)."
            }
            $target.ultimaAccion = "Fechas editadas el $nowStamp ($isoIni a $isoFin).$extraMessage"
            Write-VacationLog -Level 'ACTION' -LogPath $LogPath -Message "EDICIÓN CON REACTIVACIÓN: '$sam' actualizado ($isoIni a $isoFin) y reactivado en AD."
        } catch {
            return [PSCustomObject]@{
                httpStatus = 500
                success    = $false
                code       = 'AD_ERROR'
                title      = 'Error al actualizar cuenta en AD'
                message    = "No se pudo reactivar la cuenta '$sam' al actualizar fechas: $($_.Exception.Message)"
                entry      = $target
            }
        }
    } else {
        $target.ultimaAccion = "Fechas actualizadas el $nowStamp (Inicio: $isoIni, Fin: $isoFin, Reactivación: $newReactivacion)."
        Write-VacationLog -Level 'INFO' -LogPath $LogPath -Message "Fechas editadas para '$sam': Inicio=$isoIni, Fin=$isoFin, Reactivación=$newReactivacion."
    }

    Save-VacationScheduleStore -Entries $entries -StorePath $StorePath

    # Si quedo en Pendiente y el nuevo rango ya aplica hoy, ejecutar barrido inmediato para inhabilitar
    if ($target.estado -eq 'Pendiente' -and $hoyStr -ge $isoIni -and $hoyStr -le $isoFin) {
        $syncRes = Invoke-VacationScheduleSync `
            -StorePath $StorePath `
            -LogPath $LogPath `
            -ReferenceDate $today `
            -Origin 'EdicionWeb' `
            -GetUserCommand $GetUserCommand `
            -DisableAccountCommand $DisableAccountCommand `
            -EnableAccountCommand $EnableAccountCommand
        $refreshed = @($syncRes.entries | Where-Object { [string]$_.id -eq $EntryId.Trim() } | Select-Object -First 1)
        if ($refreshed.Count -gt 0) { $target = $refreshed[0] }
        $extraMessage = " Se aplicó el barrido inmediato para las nuevas fechas vigentes."
    }

    return [PSCustomObject]@{
        httpStatus = 200
        success    = $true
        code       = 'VACATION_UPDATED'
        title      = 'Programación actualizada'
        message    = "Se actualizaron las fechas de '$sam' ($isoIni al $isoFin).$extraMessage"
        entry      = $target
    }
}

function Cancel-VacationScheduleEntry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EntryId,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    $entries = @(Get-VacationScheduleStore -StorePath $StorePath)
    $target = $entries | Where-Object { [string]$_.id -eq $EntryId.Trim() } | Select-Object -First 1

    if ($null -eq $target) {
        return [PSCustomObject]@{
            httpStatus = 404
            success    = $false
            code       = 'ENTRY_NOT_FOUND'
            title      = 'Registro no encontrado'
            message    = "No se encontró ninguna programación de vacaciones con ID '$EntryId'."
            entry      = $null
        }
    }

    if ($target.estado -in @('Finalizado', 'Cancelado', 'BloqueadoPorRetiro')) {
        return [PSCustomObject]@{
            httpStatus = 422
            success    = $false
            code       = 'ENTRY_NOT_CANCELLABLE'
            title      = 'No se puede cancelar'
            message    = "El registro ya se encuentra en estado '$($target.estado)'."
            entry      = $target
        }
    }

    $nowStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $sam = ([string]$target.samAccountName).Trim()

    if ($target.estado -eq 'EnVacaciones') {
        try {
            if ($null -eq $GetUserCommand -or $null -eq $EnableAccountCommand) {
                Initialize-ADModule
            }

            $adUser = if ($null -ne $GetUserCommand) {
                & $GetUserCommand $sam
            } else {
                Get-ADUser -Identity $sam -Properties SamAccountName, DisplayName, Enabled, Description, DistinguishedName -ErrorAction Stop
            }

            if ($null -eq $adUser) {
                throw "La cuenta '$sam' no fue encontrada en Active Directory."
            }

            $retireCheck = Test-ADUserRetiredSafeguard -AdUser $adUser
            if ($retireCheck.IsRetired) {
                $target.estado = 'BloqueadoPorRetiro'
                $target.ultimaAccion = "REACTIVACIÓN ABORTADA al cancelar el ${nowStamp}: cuenta retirada en AD ($($retireCheck.Reason))."
                $target.fechaActualizacion = $nowStamp
                Save-VacationScheduleStore -Entries $entries -StorePath $StorePath
                Write-VacationLog -Level 'ALERT' -LogPath $LogPath -Message "ALERTA CRÍTICA al cancelar '$sam': cuenta retirada ($($retireCheck.Reason)). Se ABORTÓ Enable-ADAccount."
                return [PSCustomObject]@{
                    httpStatus = 200
                    success    = $true
                    code       = 'BLOCKED_BY_RETIREMENT'
                    title      = 'Alerta: reactivación bloqueada por retiro'
                    message    = "Se ABORTÓ la reactivación de '$sam' al cancelar vacaciones porque la cuenta figura como retirada ($($retireCheck.Reason)). Estado cambiado a BloqueadoPorRetiro."
                    entry      = $target
                }
            }

            if ($null -ne $EnableAccountCommand) {
                & $EnableAccountCommand $sam
            } else {
                Enable-ADAccount -Identity $sam -ErrorAction Stop
            }

            $target.estado = 'Cancelado'
            $target.ultimaAccion = "Vacaciones canceladas el $nowStamp. Cuenta '$sam' reactivada inmediatamente en Active Directory."
            $target.fechaActualizacion = $nowStamp
            Save-VacationScheduleStore -Entries $entries -StorePath $StorePath
            Write-VacationLog -Level 'ACTION' -LogPath $LogPath -Message "CANCELADO CON REACTIVACIÓN: '$sam' cancelado estando EnVacaciones y reactivado en AD."

            return [PSCustomObject]@{
                httpStatus = 200
                success    = $true
                code       = 'VACATION_CANCELLED_REACTIVATED'
                title      = 'Vacaciones canceladas y cuenta reactivada'
                message    = "La programación de '$sam' fue cancelada y su cuenta fue reactivada inmediatamente en Active Directory."
                entry      = $target
            }
        } catch {
            return [PSCustomObject]@{
                httpStatus = 500
                success    = $false
                code       = 'AD_ERROR'
                title      = 'Error al reactivar cuenta'
                message    = "No fue posible reactivar la cuenta '$sam' en Active Directory al cancelar vacaciones: $($_.Exception.Message)"
                entry      = $target
            }
        }
    }

    # Si estaba Pendiente u OmitidoPorFechaVencida
    $target.estado = 'Cancelado'
    $target.ultimaAccion = "Programación cancelada el $nowStamp (sin cambios en Active Directory)."
    $target.fechaActualizacion = $nowStamp
    Save-VacationScheduleStore -Entries $entries -StorePath $StorePath
    Write-VacationLog -Level 'INFO' -LogPath $LogPath -Message "CANCELADO: programación pendiente de '$sam' cancelada sin modificar AD."

    return [PSCustomObject]@{
        httpStatus = 200
        success    = $true
        code       = 'VACATION_CANCELLED'
        title      = 'Programación cancelada'
        message    = "La programación de vacaciones de '$sam' fue cancelada correctamente."
        entry      = $target
    }
}


# =============================================================================
# Controladores HTTP API - Modulo 3 (Vacaciones Programadas)
# =============================================================================

function Invoke-VacationPreviewApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [scriptblock]$SearchUsersCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'FORBIDDEN'
                title         = 'Acceso denegado'
                message       = $SessionInfo.message
                items         = @()
                unmatchedRows = @()
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'INVALID_PAYLOAD'
                title         = 'Solicitud inválida'
                message       = 'El cuerpo de la petición no puede estar vacío.'
                items         = @()
                unmatchedRows = @()
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'INVALID_JSON'
                title         = 'Formato JSON inválido'
                message       = 'El cuerpo de la petición no contiene un formato JSON válido.'
                items         = @()
                unmatchedRows = @()
            }
        }
    }

    $csvProp = $parsed.PSObject.Properties['csvContent']
    $xlsxProp = $parsed.PSObject.Properties['xlsxBase64']
    $csvVal = if ($null -ne $csvProp -and $null -ne $csvProp.Value) { [string]$csvProp.Value } else { '' }
    $xlsxVal = if ($null -ne $xlsxProp -and $null -ne $xlsxProp.Value) { [string]$xlsxProp.Value } else { '' }

    if ([string]::IsNullOrWhiteSpace($csvVal) -and [string]::IsNullOrWhiteSpace($xlsxVal)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success       = $false
                code          = 'MISSING_FILE_CONTENT'
                title         = 'Archivo requerido'
                message       = 'Debe proporcionar el contenido del archivo CSV o XLSX en la solicitud.'
                items         = @()
                unmatchedRows = @()
            }
        }
    }

    $result = Invoke-VacationPreview -CsvContent $csvVal -XlsxBase64 $xlsxVal -SearchUsersCommand $SearchUsersCommand

    return [PSCustomObject]@{
        httpStatus = $result.httpStatus
        body       = [PSCustomObject]@{
            success       = $result.success
            code          = $result.code
            title         = $result.title
            message       = $result.message
            items         = $result.items
            unmatchedRows = $result.unmatchedRows
        }
    }
}

function Invoke-VacationListApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [bool]$AutoSyncDueEntries = $true
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success  = $false
                code     = 'FORBIDDEN'
                title    = 'Acceso denegado'
                message  = $SessionInfo.message
                entries  = @()
                alerts   = @()
                logLines = @()
            }
        }
    }

    try {
        $entries = @(Get-VacationScheduleStore -StorePath $StorePath)

        # Auto-barrido preventivo si existen registros pendientes o por reactivar cuya fecha ya llego hoy
        if ($AutoSyncDueEntries -and $entries.Count -gt 0) {
            $hoyStr = (Get-Date).Date.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            $hasDueAction = $false
            foreach ($item in $entries) {
                $st = ([string]$item.estado).Trim()
                $fIni = ([string]$item.fechaInicio).Trim()
                $fReac = if (-not [string]::IsNullOrWhiteSpace($item.fechaReactivacion)) {
                    ([string]$item.fechaReactivacion).Trim()
                } else {
                    Get-VacationReactivationDate -FechaFinIso ([string]$item.fechaFin).Trim()
                }
                if (($st -eq 'Pendiente' -and $hoyStr -ge $fIni) -or ($st -eq 'EnVacaciones' -and $hoyStr -ge $fReac)) {
                    $hasDueAction = $true
                    break
                }
            }

            if ($hasDueAction) {
                try {
                    $syncAuto = Invoke-VacationScheduleSync -StorePath $StorePath -LogPath $LogPath -Origin 'AutoVerificacion'
                    $entries = @($syncAuto.entries)
                } catch {}
            }
        }

        $logLines = @(Get-VacationLogTail -MaxLines 80 -LogPath $LogPath)
        $blockedEntries = @($entries | Where-Object { $_.estado -eq 'BloqueadoPorRetiro' })
        $alerts = @($blockedEntries | ForEach-Object {
            "ALERTA RETIRO ($($_.samAccountName)): $($_.ultimaAccion)"
        })

        return [PSCustomObject]@{
            httpStatus = 200
            body       = [PSCustomObject]@{
                success  = $true
                code     = 'VACATION_LIST_OK'
                title    = 'Agenda de vacaciones'
                message  = "Registros cargados: $($entries.Count)."
                entries  = $entries
                alerts   = $alerts
                logLines = $logLines
            }
        }
    } catch {
        return [PSCustomObject]@{
            httpStatus = 500
            body       = [PSCustomObject]@{
                success  = $false
                code     = 'STORE_ERROR'
                title    = 'Error al leer agenda'
                message  = "No fue posible consultar data/vacaciones.json: $($_.Exception.Message)"
                entries  = @()
                alerts   = @()
                logLines = @()
            }
        }
    }
}

function Invoke-VacationScheduleApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [Nullable[DateTime]]$ReferenceDate = $null,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                entries = @()
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                entries = @()
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                entries = @()
            }
        }
    }

    $entriesProp = $parsed.PSObject.Properties['entries']
    if ($null -eq $entriesProp -or $null -eq $entriesProp.Value) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_ENTRIES'
                title   = 'Registros requeridos'
                message = 'Debe proporcionar el arreglo entries en la solicitud.'
                entries = @()
            }
        }
    }

    $entriesToAdd = @($entriesProp.Value)
    $addRes = Add-VacationScheduleEntries -EntriesToAdd $entriesToAdd -StorePath $StorePath -LogPath $LogPath

    if (-not $addRes.success) {
        return [PSCustomObject]@{
            httpStatus = $addRes.httpStatus
            body       = [PSCustomObject]@{
                success         = $false
                code            = $addRes.code
                title           = $addRes.title
                message         = $addRes.message
                addedCount      = $addRes.addedCount
                duplicateCount  = $addRes.duplicateCount
                invalidCount    = $addRes.invalidCount
                skippedMessages = $addRes.skippedMessages
                entries         = @(Get-VacationScheduleStore -StorePath $StorePath)
                logLines        = @(Get-VacationLogTail -LogPath $LogPath)
            }
        }
    }

    # Disparar barrido inmediato automatico para inhabilitar de una vez a quienes ya esten en rango hoy
    $syncSummary = $null
    $finalMessage = $addRes.message
    if ($addRes.addedCount -gt 0) {
        $syncSummary = Invoke-VacationScheduleSync `
            -StorePath $StorePath `
            -LogPath $LogPath `
            -ReferenceDate $ReferenceDate `
            -Origin 'ProgramacionWeb' `
            -GetUserCommand $GetUserCommand `
            -DisableAccountCommand $DisableAccountCommand `
            -EnableAccountCommand $EnableAccountCommand

        $finalMessage = "$($addRes.message) $($syncSummary.message)"
    }

    $allEntries = @(Get-VacationScheduleStore -StorePath $StorePath)
    $allLogs = @(Get-VacationLogTail -LogPath $LogPath)

    return [PSCustomObject]@{
        httpStatus = 200
        body       = [PSCustomObject]@{
            success         = $true
            code            = $addRes.code
            title           = $addRes.title
            message         = $finalMessage
            addedCount      = $addRes.addedCount
            duplicateCount  = $addRes.duplicateCount
            invalidCount    = $addRes.invalidCount
            skippedMessages = $addRes.skippedMessages
            sync            = if ($null -ne $syncSummary) {
                [PSCustomObject]@{
                    disabledCount            = $syncSummary.disabledCount
                    enabledCount             = $syncSummary.enabledCount
                    blockedByRetirementCount = $syncSummary.blockedByRetirementCount
                    skippedExpiredCount      = $syncSummary.skippedExpiredCount
                    alerts                   = $syncSummary.alerts
                }
            } else { $null }
            entries         = $allEntries
            logLines        = $allLogs
        }
    }
}

function Invoke-VacationUpdateApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [Nullable[DateTime]]$ReferenceDate = $null,
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                entry   = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                entry   = $null
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                entry   = $null
            }
        }
    }

    $idProp = $parsed.PSObject.Properties['id']
    $iniProp = $parsed.PSObject.Properties['fechaInicio']
    $finProp = $parsed.PSObject.Properties['fechaFin']

    $entryId = if ($null -ne $idProp -and $null -ne $idProp.Value) { [string]$idProp.Value } else { '' }
    $fInicio = if ($null -ne $iniProp -and $null -ne $iniProp.Value) { [string]$iniProp.Value } else { '' }
    $fFin = if ($null -ne $finProp -and $null -ne $finProp.Value) { [string]$finProp.Value } else { '' }

    if ([string]::IsNullOrWhiteSpace($entryId)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_ID'
                title   = 'ID requerido'
                message = 'Debe proporcionar el ID del registro a actualizar.'
                entry   = $null
            }
        }
    }

    $res = Update-VacationScheduleEntry `
        -EntryId $entryId `
        -FechaInicio $fInicio `
        -FechaFin $fFin `
        -StorePath $StorePath `
        -LogPath $LogPath `
        -ReferenceDate $ReferenceDate `
        -GetUserCommand $GetUserCommand `
        -DisableAccountCommand $DisableAccountCommand `
        -EnableAccountCommand $EnableAccountCommand

    return [PSCustomObject]@{
        httpStatus = $res.httpStatus
        body       = [PSCustomObject]@{
            success  = $res.success
            code     = $res.code
            title    = $res.title
            message  = $res.message
            entry    = $res.entry
            entries  = @(Get-VacationScheduleStore -StorePath $StorePath)
            logLines = @(Get-VacationLogTail -LogPath $LogPath)
        }
    }
}

function Invoke-VacationCancelApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody,
        [string]$StorePath = '',
        [string]$LogPath = '',
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                entry   = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($RawBody)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_PAYLOAD'
                title   = 'Solicitud inválida'
                message = 'El cuerpo de la petición no puede estar vacío.'
                entry   = $null
            }
        }
    }

    $parsed = $null
    try {
        $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'INVALID_JSON'
                title   = 'Formato JSON inválido'
                message = 'El cuerpo de la petición no contiene un formato JSON válido.'
                entry   = $null
            }
        }
    }

    $idProp = $parsed.PSObject.Properties['id']
    $entryId = if ($null -ne $idProp -and $null -ne $idProp.Value) { [string]$idProp.Value } else { '' }

    if ([string]::IsNullOrWhiteSpace($entryId)) {
        return [PSCustomObject]@{
            httpStatus = 400
            body       = [PSCustomObject]@{
                success = $false
                code    = 'MISSING_ID'
                title   = 'ID requerido'
                message = 'Debe proporcionar el ID del registro a cancelar.'
                entry   = $null
            }
        }
    }

    $res = Cancel-VacationScheduleEntry `
        -EntryId $entryId `
        -StorePath $StorePath `
        -LogPath $LogPath `
        -GetUserCommand $GetUserCommand `
        -EnableAccountCommand $EnableAccountCommand

    return [PSCustomObject]@{
        httpStatus = $res.httpStatus
        body       = [PSCustomObject]@{
            success  = $res.success
            code     = $res.code
            title    = $res.title
            message  = $res.message
            entry    = $res.entry
            entries  = @(Get-VacationScheduleStore -StorePath $StorePath)
            logLines = @(Get-VacationLogTail -LogPath $LogPath)
        }
    }
}

function Invoke-VacationSyncApiController {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$SessionInfo,
        [AllowEmptyString()]
        [string]$RawBody = '',
        [string]$StorePath = '',
        [string]$LogPath = '',
        [scriptblock]$GetUserCommand = $null,
        [scriptblock]$DisableAccountCommand = $null,
        [scriptblock]$EnableAccountCommand = $null
    )

    if (-not $SessionInfo.authorized) {
        return [PSCustomObject]@{
            httpStatus = 403
            body       = [PSCustomObject]@{
                success = $false
                code    = 'FORBIDDEN'
                title   = 'Acceso denegado'
                message = $SessionInfo.message
                entries = @()
            }
        }
    }

    $refDate = $null
    if (-not [string]::IsNullOrWhiteSpace($RawBody)) {
        try {
            $parsed = $RawBody | ConvertFrom-Json -ErrorAction Stop
            $refProp = $parsed.PSObject.Properties['referenceDate']
            if ($null -ne $refProp -and -not [string]::IsNullOrWhiteSpace([string]$refProp.Value)) {
                $isoRef = ConvertTo-IsoDateString -RawDate ([string]$refProp.Value)
                if (-not [string]::IsNullOrWhiteSpace($isoRef)) {
                    $refDate = [DateTime]::ParseExact($isoRef, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
                }
            }
        } catch {}
    }

    $res = Invoke-VacationScheduleSync `
        -StorePath $StorePath `
        -LogPath $LogPath `
        -ReferenceDate $refDate `
        -Origin 'ManualWeb' `
        -GetUserCommand $GetUserCommand `
        -DisableAccountCommand $DisableAccountCommand `
        -EnableAccountCommand $EnableAccountCommand

    return [PSCustomObject]@{
        httpStatus = $res.httpStatus
        body       = [PSCustomObject]@{
            success                  = $res.success
            code                     = $res.code
            title                    = $res.title
            message                  = $res.message
            referenceDate            = $res.referenceDate
            disabledCount            = $res.disabledCount
            enabledCount             = $res.enabledCount
            blockedByRetirementCount = $res.blockedByRetirementCount
            skippedExpiredCount      = $res.skippedExpiredCount
            errorCount               = $res.errorCount
            alerts                   = $res.alerts
            entries                  = $res.entries
            logLines                 = $res.logLines
        }
    }
}
