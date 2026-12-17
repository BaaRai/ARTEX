# Pandora FMS: entorno de demo y diapositivas interactivas

Esta referencia recoge cómo preparar el entorno de Pandora FMS para grabar y
cómo construir diapositivas interactivas con su estética.

## 1. Reutilizar o levantar Pandora FMS en Docker

Comprobar si ya hay un contenedor en uso:

```bash
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' | grep -i pandora
curl -s -o /dev/null -w "%{http_code}\n" http://localhost/pandora_console/
```

Si no hay ninguno, levantar el entorno de desarrollo del equipo (por ejemplo
`~/code/pandora_workspace/run dev-environment`). Notas prácticas:

- Si se lanza en segundo plano sin terminal interactiva, usar un PTY
  (`script -qec "./run dev-environment" /tmp/pandora.log &`), porque Docker
  necesita `-t`.
- Si el script falla porque falta `install.php` o las licencias, restaurar los
  `.bak` del repositorio antes de relanzar.
- Esperar a que la consola responda y a que termine la instalación.
- Credenciales habituales: `admin` / `pandora` en
  `http://localhost/pandora_console/`.
- Si aparece el asistente general de configuración ("Pandora FMS configuration
  wizard"), complétalo o ciérralo antes de grabar; si no, aparecerá como modal en
  todas las páginas.

## 2. Cargar el `.disco` y preparar la tarea

1. **Management → Discovery → Manage disco packages → Upload** y subir el
   `.disco` del plugin.
2. Verificar que la versión en `tdiscovery_apps` coincide con la del paquete.
3. Para tareas de aplicación de Discovery, en `trecon_task` el campo `type` debe
   ser `15`; si no, el asistente responde "Task not defined".
4. Para que la tarea aparezca como **Done 100 %** con resumen:
   `status = -1`, `setup_complete = 1` y `summary` con el JSON del resumen.
   Si la tarea se deja programada, el cron puede reejecutarla y sobrescribir el
   resumen; deshabilitarla después de preparar la demo.
5. La lista de tareas de Azure está en **Task list → Cloud tasks**.

## 3. Credenciales

Crear la credencial de Azure en **Management → Resources → Manage groups →
pestaña Credential store**. Campos: Client ID, Application secret, Tenant or
domain name y Subscription id. El identificador no admite espacios (por ejemplo
`azure-demo`). Para la demo se pueden usar valores ficticios y dejar claro en el
`README.md` que no es una credencial real.

## 4. Datos de demo: agentes, módulos y estados

Si no hay acceso al sistema real, se pueden crear agentes/módulos de demo en una
base de datos de Pandora o mediante un mock/Docker. Recomendaciones aprendidas
en vídeos anteriores:

- **Nombre y alias**: usar aliases legibles (`AZURE-MC`, `westeurope`,
  `RG-WEB/VM-WEB01`). El nombre interno puede ser cualquiera único.
- **`id_os`**: en Pandora FMS `100` es `CLUSTER_OS_ID`; un agente con `id_os=100`
  enlaza a la vista de clúster en lugar de a la ficha normal. Usar `id_os=1`
  (Linux) para agentes normales.
- **`server_name`**: asignar el nombre del servidor (por ejemplo `pandorafms`) a
  todos los agentes de demo; si queda vacío aparece el aviso "The agent has no
  server assigned".
- **Lista de agentes**: DataTables repinta la tabla por AJAX. Para ocultar filas
  de servidor y mantener el contador hay que usar un `MutationObserver` en la
  página, no basta con ocultarlas una vez.
- **Estados**: en `tagente_estado`, `0` = normal, `1` = crítico, `2` = warning,
  `3` = unknown, `4` = no data. Una VM desasignada puede ir con estado `1` en
  `State` y `Instance State (bool)`.
- **Contadores**: actualizar `total_count`, `normal_count`, `critical_count`,
  `warning_count` y `unknown_count` en `tagente` para que la lista muestre el
  color y el número de módulos correctos.
- **Histórico y gráficas**: insertar algunos puntos en `tagente_datos` (numéricos)
  y `tagente_datos_string` para que los diálogos de detalle de módulo tengan
  contenido.
- **Refresco antes de grabar**: los datos de demo caducan y pasan a `unknown`.
  Actualizar timestamps, `ultimo_contacto`, contadores y borrar eventos de los
  agentes de demo justo antes de empezar.

Ejemplo orientativo de refresco (ajustar IDs y grupo):

```sql
UPDATE tagente_estado e
JOIN tagente_modulo m ON e.id_agente_modulo = m.id_agente_modulo
SET e.timestamp = NOW(),
    e.utimestamp = UNIX_TIMESTAMP(),
    e.last_status_change = UNIX_TIMESTAMP(),
    e.last_dynamic_update = UNIX_TIMESTAMP(),
    e.last_unknown_update = UNIX_TIMESTAMP(),
    e.estado = CASE WHEN m.id_agente = 10 THEN 1 ELSE 0 END,
    e.last_status = CASE WHEN m.id_agente = 10 THEN 1 ELSE 0 END,
    e.last_known_status = CASE WHEN m.id_agente = 10 THEN 1 ELSE 0 END
WHERE m.id_agente IN (3,4,5,6,7,8,9,10);

UPDATE tagente a
SET ultimo_contacto = NOW(),
    ultimo_contacto_remoto = NOW(),
    total_count = (SELECT COUNT(*) FROM tagente_modulo m WHERE m.id_agente = a.id_agente),
    normal_count = (SELECT COUNT(*) FROM tagente_estado e
                    JOIN tagente_modulo m ON e.id_agente_modulo = m.id_agente_modulo
                    WHERE m.id_agente = a.id_agente AND e.estado = 0),
    critical_count = (SELECT COUNT(*) FROM tagente_estado e
                      JOIN tagente_modulo m ON e.id_agente_modulo = m.id_agente_modulo
                      WHERE m.id_agente = a.id_agente AND e.estado = 1),
    warning_count = 0, unknown_count = 0, notinit_count = 0
WHERE a.id_grupo = 12;

DELETE FROM tevento WHERE id_agente IN (3,4,5,6,7,8,9,10);
```

## 5. Mock o Docker para datos que no son de Pandora

Cuando el vídeo explica una integración con un sistema externo:

- Usar un contenedor Docker o un mock HTTP que sirva los datos que consumiría el
  plugin.
- Documentar en el `README.md` que es un mock y qué datos sirve.
- Si se simula una API, intentar que las respuestas sean coherentes con la
  documentación del plugin y con lo que se cuenta en la locución.

## 6. Diapositivas interactivas con estética Pandora

Cuando una parte no se pueda enseñar en la interfaz real (un árbol que depende
de un cloud sin acceso, un estado que no se puede reproducir, etc.):

1. Copiar `scripts/pandora-slide-template.html` y personalizar el contenido.
2. Mantener la estructura visual de la consola: barra superior con logo, menú
   lateral, migas de pan, título, paneles, tablas y estados verde/rojo.
3. Usar los colores de Pandora FMS:
   - Azul oscuro: `#0b2a4a`
   - Azul de enlace: `#1f6fb2`
   - Verde: `#00a65a`
   - Fondo: `#f4f6f9` y `#ffffff`
   - Texto: `#10263d` y `#5b7085`
4. Añadir controles interactivos reales: casillas, interruptores, pestañas,
   botones o campos que respondan al ratón.
5. Servir la skill o la carpeta que contiene `assets/` y `scripts/` por HTTP:

```bash
cd ~/.agents/skills/video-generation-with-voice
python3 -m http.server 8099
```

Abrir en el navegador del display de grabación:

```text
http://127.0.0.1:8099/scripts/pandora-slide-template.html
```

6. Grabar la diapositiva en directo mientras el cursor real pulsa las casillas o
   los interruptores. No capturar una imagen fija de la diapositiva.
7. Si se usan varias diapositivas, crear una página por vista o secciones con
   `?slide=N`; cada una se graba en vivo cuando toque en el guión.
