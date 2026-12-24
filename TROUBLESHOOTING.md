Guía de Diagnóstico y Solución de Problemas (TROUBLESHOOTING.md)
Este documento complementa al README.md de wazuh-soc-ai-triage y cubre los pasos para diagnosticar y resolver fallos cuando las alertas de Wazuh SIEM (Docker) no generan reportes HTML en el servicio Java (SocAiTriageServer v2.4) en Windows 11.

Flujo de verificación de extremo a extremo
Cuando una alerta no genera un reporte en java-service/output/, revisa cada eslabón en este orden:

Servicio origen (Kali / Agente) → ¿Se generó el log de ataque (ej. sshd activo)?

Wazuh Manager (alerts.json) → ¿La alerta superó el umbral <level>7</level>?

Integrador (integrations.log) → ¿wazuh-integratord ejecutó custom-ai-triage sin errores?

Red y Firewall → ¿El contenedor Docker alcanza http://IP_WINDOWS:8080/health?

Servicio Java (SocAiTriageServer) → ¿Recibió el POST y coincidió el token Bearer?

Ollama → ¿Respondió el modelo qwen2.5:3b antes del timeout?

1. Verificar que el servicio Java esté escuchando (Windows 11)
En PowerShell de Windows 11:

PowerShell
Invoke-RestMethod -Uri "http://127.0.0.1:8080/health"
Debe devolver: status: ok, version: 2.4.

Si no responde:

Confirma que la ventana de PowerShell con java -cp src/main/java SocAiTriageServer siga abierta y sin errores.

Verifica que ollama list muestre qwen2.5:3b y que Ollama esté activo.

2. Verificar red desde Docker hacia Windows 11 (osboxes)
Bash
docker exec single-node-wazuh.manager-1 curl -s http://192.168.14.1:8080/health
(Reemplaza 192.168.14.1 por la IP actual de tu adaptador VMnet8 en Windows si cambió).

Si no responde o se queda colgado:

Revisa la regla del Firewall de Windows 11 (PowerShell como Administrador):

PowerShell
New-NetFirewallRule -DisplayName "Wazuh SOC AI Triage (8080)" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
Confirma que server.host=0.0.0.0 en java-service/config.properties (no 127.0.0.1).

3. Verificar que wazuh-integratord esté activo y sin errores
Bash
docker exec single-node-wazuh.manager-1 grep -i integrat /var/ossec/logs/ossec.log | tail -n 20
docker exec single-node-wazuh.manager-1 tail -n 30 /var/ossec/logs/integrations.log
Debe aparecer: Enabling integration for: 'custom-ai-triage'.

Error 401 Unauthorized: el <api_key> en /var/ossec/etc/ossec.conf no coincide con server.api_token de java-service/config.properties.

Error Permission denied: vuelve a aplicar permisos dentro del contenedor:

Bash
docker exec -u 0 single-node-wazuh.manager-1 chown root:wazuh /var/ossec/integrations/custom-ai-triage
docker exec -u 0 single-node-wazuh.manager-1 chmod 750 /var/ossec/integrations/custom-ai-triage
Error python3: not found: verifica que la primera línea de /var/ossec/integrations/custom-ai-triage sea #!/var/ossec/framework/python/bin/python3.

4. ¿Por qué los intentos fallidos de SSH no dispararon un reporte HTML?
Causa A: Atacar al host osboxes donde corre Docker
El contenedor single-node-wazuh.manager-1 no lee automáticamente el /var/log/auth.log del host osboxes. Los intentos SSH deben dirigirse a una máquina que sí tenga wazuh-agent instalado (por ejemplo, Kali en 192.168.14.133).

Causa B: Servicio ssh apagado en el agente Kali
Si ves Connection refused en el puerto 22:

Bash
sudo systemctl start ssh
sudo systemctl status ssh
Causa C: Pocos intentos (no alcanza <level>7</level>)
Un solo intento fallido de SSH genera una regla de nivel 5 y no activa <level>7</level>. Para disparar la regla de fuerza bruta (nivel 10), lanza al menos 10 intentos seguidos:

Bash
for i in {1..10}; do ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no admin@192.168.14.133; done
Comprobar si la alerta llegó a alerts.json
Bash
docker exec single-node-wazuh.manager-1 grep -E '"level":([7-9]|1[0-5])' /var/ossec/logs/alerts/alerts.json | tail -n 10
Si la alerta sí aparece aquí pero no llega a Windows 11, el problema está en custom-ai-triage o en la red (pasos 2 y 3). Si no aparece aquí, la alerta aún no ha sido generada o clasificada con nivel >= 7 por Wazuh.