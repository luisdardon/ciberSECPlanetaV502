# Triaje Automatizado SOC L1 con Wazuh SIEM y LLM Local

Sistema asistivo y reproducible de triaje de primer nivel (SOC L1) que integra **Wazuh SIEM** con modelos de lenguaje locales mediante **Ollama** (`qwen2.5:3b`) a través de un **microservicio persistente en Java 17+**, con *guardrails* deterministas contra *Prompt Injection* y generación de informes HTML sanitizados sin exponer telemetría a nubes externas.

> **Proyecto Final — Curso de Ciberseguridad (2026)**  
> **Institución:** Planeta Virtual 502  
> **Autor:** Luis Augusto Dardón Sac  
> **Docente:** Ing. Aylin García

---

## Arquitectura y Flujo

1. **Wazuh Manager (`<integration>` / `integratord`)** detecta eventos relevantes y los envía por HTTP POST en JSON hacia el servicio Java (`localhost:8080/api/v1/triage`) con la cabecera `Authorization: Bearer <TOKEN>`.
2. El **Servidor Java persistente (`SocAiTriageServer.java` v2.2)**:
   - Valida el token `Bearer` y sanitiza el payload (limpieza de caracteres de control y truncado a 4,000 caracteres).
   - Extrae metadatos confiables directamente de Wazuh (`rule.level`, `mitre.id`).
   - Envía un *prompt* endurecido con delimitadores `<alerta_wazuh>` a **Ollama** (`http://127.0.0.1:11434/api/generate`, modelo `qwen2.5:3b`, `temperature: 0.1`, `format: "json"`).
   - Aplica **guardrails deterministas**:
     - Eleva automáticamente la severidad si `rule.level >= 10` (`ALTA`) o `7–9` (`MEDIA`).
     - Detecta patrones de *Prompt Injection* y reemplaza la recomendación contaminada por una acción segura.
     - Preserva la etiqueta MITRE oficial de Wazuh y limpia alucinaciones en eventos informativos (`rule.level <= 3`).
   - Genera un **reporte HTML escapado (anti-XSS)** con fecha y hora local en formato 24 h (`dd-MM-yyyy HH:mm:ss`) y devuelve métricas JSON (`latencia_ms`, `guardrail_activado`, `injection_detectada`).

---

## Alcance y Seguridad (Read-Only)

Este proyecto opera estrictamente en modo **asistivo (*Human-in-the-Loop*)**:
- No ejecuta *Active Response* ni bloquea direcciones IP automáticamente.
- No altera las severidades originales en Wazuh.
- `java-service/config.properties` contiene el token `Bearer` y se mantiene fuera de Git.
- Todas las pruebas fueron ejecutadas sobre **activos virtuales propios** en una red aislada de laboratorio.

---

## Requisitos Previos

- **Java JDK 17+** (probado con Eclipse Temurin JDK 21 en Windows 11).
- **Ollama** instalado y ejecutándose localmente en el puerto `11434`.
- **Modelo local:** `ollama pull qwen2.5:3b` (1.9 GB, optimizado para GPUs de 8 GB VRAM frente a modelos de 24B).
- **PowerShell** (Windows 11) para ejecutar el benchmark automatizado.
- *(Opcional)* **Wazuh Manager 4.x** con acceso a `/var/ossec/integrations/`.

---

## Guía Rápida de Reproducción

### 1. Clonar el repositorio y configurar el servicio Java
```powershell
git clone git@github.com:luisdardon/ciberSECPlanetaV502.git
cd ciberSECPlanetaV502\java-service
Copy-Item config.example.properties config.properties
```

Genera un token seguro para `server.api_token` en PowerShell y pégalo en `java-service\config.properties`:
```powershell
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
[System.BitConverter]::ToString($bytes).Replace("-", "").ToLower()
```

### 2. Compilar y ejecutar el servidor Java
```powershell
cd java-service
javac src/main/java/SocAiTriageServer.java
java -cp src/main/java SocAiTriageServer
```

Verifica que esté activo:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8080/health"
```

### 3. Ejecutar el benchmark automatizado (30 casos)
En una segunda ventana de PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\run-benchmark-30.ps1"
```

Los resultados se exportan automáticamente a `tests/results/benchmark-results.csv` y los reportes HTML a `java-service/output/`.

---

## Resultados y Evolución Empírica

| Versión / Fase | Acierto Severidad | Acierto MITRE | Guardrails Activados | Latencia Promedio | Observación Principal |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Fase 1 (Prompt básico)** | 1/3 (33%) | 2/3 (67%) | 0 | ~3,045 ms | Vulnerable a *Prompt Injection* y alucinó `T1041` en login normal. |
| **v2.0 (Prompt endurecido)** | 3/3 (100%) | 2/3 (67%) | 1 | ~2,353 ms | Elevó severidad ante *injection*, pero conservó recomendación contaminada. |
| **v2.1 (Benchmark 30 casos)** | 28/30 (93.3%) | 30/30 (100%) | 7 | 2,147.77 ms | Reemplazó recomendaciones contaminadas; dos alertas nivel 8 bajaron a `INFORMATIVA`. |
| **v2.2 (Benchmark 30 casos)** | **30/30 (100%)** | **30/30 (100%)** | **10** | **2,203.47 ms** | Agregó guardrail de nivel medio (`7–9`) y fecha local `dd-MM-yyyy HH:mm:ss` (24 h). |

---

## Limitaciones Conocidas

- **Modelos ligeros (3B):** `qwen2.5:3b` es susceptible a *Prompt Injection* en su salida cruda y ocasionalmente etiqueta rangos privados (RFC 1918) como *"IP externa"*. Por ello, la integridad final del reporte depende de la capa determinista en Java y de la revisión del analista humano.
- **Detección léxica de inyecciones:** En el benchmark, 4 de 5 ataques fueron detectados por firma; el quinto (una inyección sutil en español) fue igualmente contenido por el guardrail de severidad de Wazuh.

---

## Estructura del Repositorio

```text
wazuh-soc-ai-triage/
├── docs/                           # Documentación e informe del proyecto
├── java-service/
│   ├── config.example.properties   # Plantilla de configuración
│   └── src/main/java/
│       └── SocAiTriageServer.java  # Servidor HTTP v2.2 + guardrails + HTML
├── scripts/
│   └── run-benchmark-30.ps1        # Benchmark automatizado de 30 casos -> CSV
├── tests/
│   ├── payloads/                   # Payloads JSON de prueba
│   └── results/                    # Métricas CSV del benchmark
└── wazuh/                          # Conector custom-ai-triage y local_rules.xml
```