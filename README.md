# SOC Home Lab

Laboratorio personal para practicar tareas de un analista SOC Tier 1: monitoreo, detección e investigación de eventos de seguridad. Cada laboratorio documenta lo que hice, la evidencia que obtuve y lo que aprendí.

## Laboratorios

| # | Laboratorio | Qué cubre |
|---|---|---|
| 01 | [Monitoreo de procesos con Sysmon](./Lab01-sysmon) | VM con Windows 11, instalación de Sysmon y análisis de eventos de creación de procesos |
| 02 | [SIEM con Wazuh y detección propia](./Lab02-wazuh) | Servidor Wazuh en Ubuntu, agente en Windows y regla propia sobre eventos de Sysmon |
| 03 | [Simulación de ataque con Atomic Red Team](./Lab03-atomic-red-team) | Ejecución de la técnica T1087.001 en la VM Windows, detección en Wazuh, análisis del evento y mapeo a MITRE ATT&CK |

## Herramientas

- VirtualBox
- Windows 11 Enterprise
- Sysmon (configuración de SwiftOnSecurity)
- PowerShell
- WindowsVisualEvent
- Wazuh 4.14
- Ubuntu Server 24.04
- Atomic Red Team

**Próximamente:** laboratorios en AWS (CloudTrail + Wazuh).
