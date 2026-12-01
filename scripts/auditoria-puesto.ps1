<#
.SYNOPSIS
  Auditoría rápida de un puesto Windows (solo lectura).
.NOTES
  Ejecutar en un equipo propio o autorizado, con PowerShell como administrador.
  Caso: INC-2026-001 (phishing con malware).
#>

function Show-Section($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

Show-Section '1. Información del equipo'
Get-ComputerInfo | Select-Object CsName, CsDomain, OsName, OsVersion, BiosVersion

Show-Section '2. Cuentas locales'
Get-LocalUser | Select-Object Name, Enabled, LastLogon

Show-Section '3. Administradores locales'
# El SID funciona en cualquier idioma de Windows
Get-LocalGroupMember -SID S-1-5-32-544

Show-Section '4. Servicios en ejecución'
Get-Service | Where-Object Status -eq 'Running' | Select-Object Name, DisplayName

Show-Section '5. Firewall de Windows'
Get-NetFirewallProfile | Select-Object Name, Enabled

Show-Section '6. Microsoft Defender'
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, QuickScanEndTime

Show-Section '7. Parches instalados'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, InstalledOn

Show-Section '8. Software instalado'
Get-Package | Select-Object Name, Version | Sort-Object Name

# --- Complementos para el caso de phishing ---
Show-Section 'Detecciones recientes de Defender'
Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, Resources

Show-Section 'Inicios de sesión fallidos (4625)'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50 -ErrorAction SilentlyContinue

Show-Section 'Accesos a recursos compartidos (5140, 5145)'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140,5145} -MaxEvents 100 -ErrorAction SilentlyContinue

Show-Section 'Conexiones activas y proceso asociado'
Get-NetTCPConnection -State Established |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
    @{n='Proceso';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}}

Show-Section 'Caché DNS'
Get-DnsClientCache | Select-Object Entry, Data

Show-Section 'Tareas programadas (persistencia)'
Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskName, TaskPath, State
