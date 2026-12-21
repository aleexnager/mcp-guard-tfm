# Propuesta de TFM (versión enviada al tutor)

**Título:** MCP-Guard: marco de detección y respuesta frente a ataques a agentes de IA con capacidad de acción en arquitecturas basadas en Model Context Protocol
**Modalidad:** Opción 5 (propuesta propia), que integra la Opción 1 (detección y respuesta frente a amenazas avanzadas) y la Opción 2 (ciberseguridad en IA generativa).

## Contexto y problema
Las organizaciones están pasando de usar asistentes conversacionales a desplegar agentes de IA que ejecutan acciones: leen correo, acceden a ficheros, consultan bases de datos o navegan por la web. El estándar que se está imponiendo para conectar agentes con herramientas es el Model Context Protocol (MCP). Esta capacidad de acción abre una superficie de ataque nueva: un atacante puede colocar instrucciones maliciosas en un contenido que el agente vaya a procesar, como un correo, una página web o la descripción de una herramienta, e inducirlo así a exfiltrar datos o a ejecutar acciones destructivas. Los controles corporativos actuales (SIEM, EDR, SOAR) no tienen visibilidad sobre este nuevo plano de ejecución.

## Objetivo general
Diseñar, implementar y validar en un laboratorio controlado un marco de detección y respuesta frente a ataques a agentes de IA basados en MCP, integrando la telemetría del agente en un ecosistema SOC basado en herramientas open source y midiendo cuantitativamente su eficacia.

## Objetivos específicos
Ver OE1–OE5 en las reglas del proyecto.

## Escenarios, métricas y planificación
Ver las reglas del proyecto (escenarios, diseño experimental y plan de fases).

## Consideraciones éticas
Todos los ataques se ejecutan exclusivamente en un laboratorio local aislado, sin interactuar con servicios, modelos ni repositorios de terceros.

## Índice de la memoria (≤20 págs.)
1. Introducción (1,5)
2. Estado del arte y marco de amenazas (3)
3. Metodología (1,5)
4. Diseño e implementación del laboratorio (2,5)
5. Catálogo de escenarios de ataque (3)
6. Diseño del marco defensivo MCP-Guard (3)
7. Resultados y validación (3)
8. Análisis crítico y recomendaciones (1,5)
9. Conclusiones y trabajo futuro (0,5)

Referencias (0,5)

Anexos:
- A. Guía de despliegue reproducible
- B. Código de MCP-Guard
- C. Payloads y evidencias
- D. Reglas de Wazuh
- E. Workflows de Shuffle
- F. Datos experimentales
