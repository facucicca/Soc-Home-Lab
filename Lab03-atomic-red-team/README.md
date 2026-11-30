# Lab 03: Simulación de ataque con Atomic Red Team y detección en Wazuh

## Objetivo

Simular una técnica real de atacante sobre el endpoint Windows del lab con **Atomic Red Team**. Después, verificar que la telemetría de **Sysmon** llegue a **Wazuh**, que se generen alertas y que estén mapeadas a **MITRE ATT&CK**. Es el flujo de un analista SOC Tier 1: ejecutar, detectar, investigar y documentar.

## Entorno

| Componente | Detalle |
|---|---|
| Hipervisor | VirtualBox (red NAT Network) |
| Endpoint | Windows 11 Enterprise (evaluación), agente Wazuh `LAB-Win11En` (ID `001`, IP `10.0.2.4`) |
| Telemetría | Sysmon con configuración de SwiftOnSecurity |
| SIEM | Wazuh 4.14 todo en uno en Ubuntu Server 24.04 (`10.0.2.5`) |
| Simulación | Atomic Red Team / Invoke-AtomicRedTeam (`C:\AtomicRedTeam`) |

## Técnica simulada

| Campo | Valor |
|---|---|
| Técnica | **T1087.001**: Account Discovery: Local Account |
| Test | **#8**: *Enumerate all accounts on Windows (Local)* |
| Táctica | Discovery |
| Qué ejecuta | `cmd.exe /c net user & dir c:\Users\ & cmdkey.exe /list & net localgroup "Users" & net localgroup` |

Con esto, un atacante que ya entró a un equipo arma el mapa de usuarios locales, grupos, perfiles y credenciales guardadas, para decidir cómo escalar privilegios o moverse a otros equipos.

## Procedimiento

### 1. Instalación de Atomic Red Team

Desde PowerShell como administrador:

```powershell
# Permitir la ejecución de scripts en esta sesión
Set-ExecutionPolicy Bypass -Scope Process -Force

# Excluir la carpeta de Atomic del análisis de Microsoft Defender (solo en el lab)
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"

# Instalar el framework y los atomics
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

**Problema encontrado:** la instalación fallaba con errores de bloqueo. **Microsoft Defender** detecta muchos de los atomics como maliciosos (simulan comportamiento de malware a propósito) y los bloquea o los pone en cuarentena. Además, la política de ejecución de PowerShell no dejaba correr los scripts.

**Solución:** agregar una exclusión de Defender para `C:\AtomicRedTeam` y habilitar la ejecución de scripts en la sesión.

> ⚠️ Excluir carpetas del antivirus solo tiene sentido en una VM de laboratorio aislada. En un entorno real, desactivar o excluir el EDR es justamente lo que hace un atacante (T1562.001: Impair Defenses).

### 2. Ejecución de la técnica

```powershell
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force

# Ver qué hace el test antes de ejecutarlo
Invoke-AtomicTest T1087.001 -TestNumbers 8 -ShowDetails

# Ejecutar
Invoke-AtomicTest T1087.001 -TestNumbers 8
```

![Ejecución del test](screenshots/01-invoke-atomictest.png)

## Detección en Wazuh

Busqué las alertas del agente `LAB-Win11En` en **Threat Hunting / Discover** (índice `wazuh-alerts-4.x-2026.11.20`). La ejecución del 20/11/2026 a las 20:03 generó estas alertas con las reglas por defecto de Wazuh para Sysmon:

| Rule ID | Nivel | Descripción | MITRE |
|---|---|---|---|
| 92031 | 3 | Discovery activity executed | Discovery |
| 92036 | 3 | A `C:\Windows\System32\net.exe` binary was started by a Windows cmd shell | Discovery |
| 92032 | 3 | Suspicious Windows cmd shell execution | T1087 (Account Discovery), T1059.003 (Windows Command Shell) |

![Alertas en Wazuh](screenshots/02-alertas-wazuh.png)

![Regla 92032 con mapeo a MITRE](screenshots/04-regla-92032-mitre.png)

> La regla **19009** que aparece en la misma vista no tiene relación con el ataque: es un chequeo de configuración (SCA, CIS Benchmark de Windows 11). En las 24 h había **519 eventos**, así que filtrar por agente, horario y `rule.groups` es clave para no perderse en el ruido.

## Investigación del evento (`cmdkey.exe /list`)

Analicé en detalle el evento de creación de proceso (Sysmon Event ID 1) de `cmdkey.exe`:

| Campo | Valor | Por qué importa |
|---|---|---|
| `commandLine` | `cmdkey.exe /list` | Lista las credenciales guardadas en el Administrador de credenciales de Windows |
| `image` | `C:\Windows\System32\cmdkey.exe` | Binario legítimo de Windows: técnica *living off the land* |
| `parentImage` | `C:\Windows\System32\cmd.exe` | Lo lanza una consola, no un usuario desde el explorador |
| `parentCommandLine` | `cmd.exe /c net user & dir c:\Users\ & cmdkey.exe /list & net localgroup ...` | Muestra la **cadena completa** de reconocimiento en un solo comando |
| `currentDirectory` | `C:\Users\cicca\AppData\Local\Temp\` | Ejecutar desde `Temp` es un indicador sospechoso frecuente |
| `integrityLevel` | `High` | Se ejecutó con privilegios de administrador |
| `hashes` (SHA256) | `4125CD7966810CDFAFB18157C276A88E6AC443C7C98D42593C70247045815028` | Sirve para validar el binario (p. ej. en VirusTotal) |

![Detalle del evento cmdkey](screenshots/03-evento-cmdkey.png)

**Conclusión del análisis:** cada comando por separado (`net user`, `cmdkey /list`, `net localgroup`) es legítimo y lo usa cualquier administrador. Lo sospechoso es **la combinación**: varios comandos de reconocimiento encadenados en segundos, lanzados por `cmd.exe` desde una carpeta temporal y con privilegios elevados. Para un analista, el contexto (proceso padre, línea de comandos, directorio, momento) pesa más que el binario.

## Mapeo MITRE ATT&CK

| Técnica | Nombre | Evidencia |
|---|---|---|
| T1087.001 | Account Discovery: Local Account | `net user`, `net localgroup` |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | `cmd.exe /c ...` |
| T1555.004 | Credentials from Password Stores: Windows Credential Manager | `cmdkey.exe /list` (Wazuh no la mapea, la identifiqué en el análisis) |

## Lecciones aprendidas

- Wazuh detecta la actividad con sus reglas por defecto, pero con **nivel 3** (bajo). En un SOC real, alertas de ese nivel suelen quedar sin revisar. Para que se note, haría falta **correlacionar** varios eventos de discovery del mismo host en una ventana corta y subir la severidad.
- El mapeo automático de MITRE es un punto de partida, no la respuesta final: `cmdkey /list` apunta también a acceso a credenciales.
- Los antivirus y la política de ejecución de PowerShell son el primer obstáculo al simular ataques. Saber por qué bloquean (y que excluirlos es una técnica de atacante) también forma parte del aprendizaje.
- Filtrar bien en el SIEM (agente, rango de tiempo, grupos de reglas) es lo que separa encontrar la alerta en segundos de perderse entre cientos de eventos.

## Próximos pasos

- Crear una regla propia que suba la severidad cuando se ejecute `cmdkey.exe /list`, mapeada a T1555.004.
- Probar una regla de correlación (frecuencia) para varios comandos de discovery seguidos en el mismo host.
- Ejecutar más técnicas de Atomic (p. ej. T1059.001 PowerShell, T1053.005 Scheduled Task) y documentar cuáles se detectan y cuáles no.
