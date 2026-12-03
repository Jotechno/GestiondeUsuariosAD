# Gestión de Usuarios de Dominio (Mesa de Ayuda)

Aplicación web nativa en Windows PowerShell para la gestión de cuentas de Active Directory:

1. **Desbloqueo / Contraseña:** Desbloqueo individual y restablecimiento de contraseña sobre cuentas habilitadas (acepta `nombre.apellido` o usuario único sin punto).
2. **Inhabilitación Masiva (`.csv` / `.xlsx`):** Inhabilitación inmediata por lotes para `Vacaciones` y `Paz y Salvo` (prefijo `(R) ` y traslado a `OU=AL_INACTIVOS`).
3. **Vacaciones Programadas (`.csv` / `.xlsx`):** Programación con amarre de `SamAccountName`, persistencia local en `data/vacaciones.json`, bitácora en `logs/vacaciones.log`, barrido manual (`Sincronizar ahora`) y barrido diario automático con salvaguarda anti-reactivación de retirados.

## Requisitos

- Equipo con Windows unido al dominio.
- Módulo `ActiveDirectory` (RSAT) instalado en el equipo.
- Sesión iniciada con una cuenta perteneciente a un grupo autorizado en Active Directory (`Creacion Cuentas y Equipos`, `Admins. del dominio` o `Domain Admins`).

## Ejecución

1. Hacer doble clic en `Iniciar-App.bat` (o ejecutar `powershell -ExecutionPolicy Bypass -File .\scripts\server.ps1`).
2. El navegador se abrirá automáticamente en `http://localhost:8080/`.

## Automatización Local de Vacaciones Programadas

- Registrar la tarea diaria (`00:05`, sesión `Interactive` sin guardar clave, ventana oculta y `StartWhenAvailable`):
  `powershell -ExecutionPolicy Bypass -File .\scripts\Instalar-TareaVacaciones.ps1`
- Ejecutar manualmente el barrido desde consola (o usar el botón **Sincronizar ahora** en la interfaz web):
  `powershell -ExecutionPolicy Bypass -File .\scripts\Procesar-Vacaciones.ps1 -Origin Manual`
- Desinstalar la tarea programada (opcional):
  `powershell -ExecutionPolicy Bypass -File .\scripts\Instalar-TareaVacaciones.ps1 -Desinstalar`

## Pruebas Automatizadas

- Pruebas unitarias, de controlador e interfaz:
  `powershell -ExecutionPolicy Bypass -File .\tests\backend.Tests.ps1`
- Pruebas integrales E2E (incluye servidor HTTP y Active Directory en vivo exclusivamente sobre la cuenta de pruebas `henkia.pruebas`, con restauración automática):
  `powershell -ExecutionPolicy Bypass -File .\tests\backend.Tests.ps1 -IncludeLiveHttpTests`
