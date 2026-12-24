# Triaje Automatizado SOC L1 con Wazuh SIEM y LLM Local

Sistema asistivo y reproducible de triaje de primer nivel (SOC L1) que integra **Wazuh SIEM** con modelos de lenguaje locales mediante **Ollama** (`qwen2.5:3b` y `mistral-small`) a través de un **microservicio persistente en Java**, generando informes HTML sanitizados sin exponer telemetría a nubes externas.

> **Proyecto Final — Curso de Ciberseguridad (2026)**  
> **Institución:** Planeta Virtual 502  
> **Autor:** Luis Augusto Dardón Sac  
> **Docente:** Ing. Aylin García

---

## Arquitectura y Flujo

1. **Wazuh Manager (`<integration>`)** detecta eventos relevantes (`rule.level >= 7`).
2. El script **`wazuh-wrapper/custom-ollama`** reenvía el JSON de la alerta mediante `curl` hacia `127.0.0.1:8080/alert` incluyendo un token en cabecera (`X-Triage-Token`).
3. El **Daemon Java persistente** (`HttpServer` nativo):
   - Valida el token de autenticación.
   - Extrae únicamente campos permitidos (`rule.id`, `rule.level`, `rule.description`, `agent.name`, `data.srcip`, `full_log`).
   - Sanitiza y trunca `full_log` (máx. 500 caracteres) para mitigar *prompt injection*.
   - Consulta la API local de **Ollama** (`127.0.0.1:11434/api/generate`) exigiendo `"format": "json"` y un *timeout* calibrado.
   - Aplica **escape HTML** a toda la salida antes de renderizar el informe.
   - Si Ollama no responde o excede el *timeout*, genera un reporte de contingencia: `[IA No Disponible - Revisión Manual Requerida]`.

## Alcance y Seguridad (Read-Only)

Este proyecto opera estrictamente en modo **asistivo (*Human-in-the-Loop*)**:
- No ejecuta *Active Response* ni bloquea direcciones IP.
- No altera las severidades originales en Wazuh.
- Todas las pruebas fueron ejecutadas sobre **activos virtuales propios** en una red aislada de laboratorio.

## Requisitos Previos

- **Java JDK 17+** (sin dependencias externas pesadas).
- **Wazuh Manager** (4.x) con acceso a `/var/ossec/integrations/`.
- **Ollama** instalado y ejecutándose localmente en el puerto `11434`.
- GPU recomendada de 8 GB VRAM (o CPU + RAM suficiente):
  - Modelo ligero: `ollama pull qwen2.5:3b`
  - Modelo comparativo: `ollama pull mistral-small`

## Guía Rápida de Reproducción

### 1. Clonar el repositorio y configurar variables
```bash
git clone [https://github.com/TU-USUARIO/wazuh-soc-ai-triage.git](https://github.com/TU-USUARIO/wazuh-soc-ai-triage.git)
cd wazuh-soc-ai-triage
cp config/.env.example config/.env
