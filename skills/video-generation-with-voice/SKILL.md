---
name: video-generation-with-voice
description: >
  Produce vídeos narrados a 1920x1080 y 30 fps mediante grabación real de
  interfaz o de diapositivas interactivas con estética Pandora FMS, con voz
  sintética y montaje con ffmpeg. Exige un guión en Markdown aprobado antes de
  grabar, usa el cursor real configurado en el equipo, prepara el entorno
  (Pandora Docker o mock) y entrega el vídeo en el Escritorio por defecto.
  Úsala cuando pidan grabar, crear o montar un vídeo con voz, tutorial, demo de
  producto o screencast. Keywords: narrated video, screencast, voiceover,
  tutorial, product demo, ffmpeg, edge-tts, Pandora FMS.
---

# Generación de vídeos narrados con grabación real

Esta skill produce vídeos narrados a partir de un guión aprobado, grabando una
sesión real de la interfaz (o de diapositivas interactivas cuando no hay vista
disponible), con el cursor real del sistema, voces sintéticas y montaje final
con ffmpeg.

## Reglas fijas (no negociables)

1. **Siempre 1920×1080, 30 fps y con voz.** Verificar con `ffprobe` antes de
   entregar.
2. **Siempre grabación real.** Nunca una secuencia de imágenes estáticas ni un
   pase de diapositivas en vídeo. La interfaz o las diapositivas interactivas se
   graban en directo mientras se usan.
3. **Cursor real del sistema.** El ratón visible debe ser el que el equipo tiene
   configurado. Se captura de la pantalla con el cursor del X server; no se
   dibuja un cursor falso en la página.
4. **Sin diapositivas de introducción ni de cierre.** El vídeo empieza y termina
   en contenido. No hay portada ni tarjeta final de despedida.
5. **Guión aprobado antes de grabar.** Primero se escribe el guión en Markdown y
   se presenta para el visto bueno. No se prepara ni se graba el vídeo hasta que
   el usuario lo apruebe explícitamente.
6. **Preparar el entorno tras la aprobación.** Levantar o reutilizar un Pandora
   FMS en Docker y preparar los datos con un mock/docker o datos de demo. Si no
   hay una vista real disponible, usar diapositivas interactivas con los colores
   y el aspecto de Pandora FMS.
7. **Salida en el Escritorio por defecto.** El vídeo final se deja en
   `~/Escritorio/` (o en la subcarpeta que se acuerde) salvo que el usuario
   indique otra ruta.
8. **Bootstrap al ejecutar la skill.** Antes de empezar, ejecutar
   `scripts/bootstrap.sh` para comprobar e instalar las herramientas y skills
   necesarias.
9. **Una escena = un audio + un momento de la grabación.** La duración real de
   la grabación manda; la narración se alinea a los inicios reales de cada
   escena.

## Cuándo usar esta skill

Actívala cuando el usuario pida:

- Grabar o generar un vídeo tutorial, demo de producto, screencast o guía narrada.
- Convertir un guión en vídeo con voz.
- Un vídeo explicativo con interfaz real o con diapositivas interactivas cuando
  no hay acceso a la vista real.

## Flujo de trabajo

### 0. Bootstrap de herramientas y skills

Ejecutar:

```bash
bash scripts/bootstrap.sh
```

El script comprueba e intenta instalar:

- `ffmpeg` y `ffprobe` (con `x11grab`).
- `python3`, `node`, `npm` y `npx`.
- `edge-tts` (`pip3 install --user edge-tts`).
- El ffmpeg interno de Playwright (`npx playwright install ffmpeg`).
- `xvfb` y `xdotool` (para capturar el cursor real en un display X).
- La skill `playwright-cli` (o Playwright para Node).
- Google Chrome o Chromium.

Si algún paso requiere `sudo` y no hay permisos, el script muestra los comandos
exactos para que el usuario los ejecute. No continuar con la grabación si falta
una herramienta crítica (cursor real, ffmpeg, TTS o navegador).

### 1. Escribir el guión y pedir aprobación (puerta obligatoria)

Antes de tocar el entorno de grabación:

- Crear un guión en Markdown, por ejemplo
  `~/Escritorio/guiones videos/guion-video-<tema>.md`.
- Incluir: título, duración objetivo, idea fuerza, escenario de datos, bloques
  con tiempos, **locución** (texto que se leerá), **en pantalla** (qué se verá y
  qué se pulsará), rótulos y anexos de datos.
- Si hay partes sin interfaz real, describir qué diapositiva interactiva se
  usará y qué se podrá pulsar en ella.
- Presentar el guión al usuario y **esperar su visto bueno explícito**.
- Iterar el guión hasta que lo apruebe. No crear tareas, no levantar el entorno
  de demo y no grabar nada antes de la aprobación.

### 2. Preparar el entorno y los datos

Una vez aprobado el guión:

- Reutilizar un Pandora FMS en Docker que ya esté en uso o levantar uno (por
  ejemplo con el entorno de desarrollo del equipo). El contenedor suele llamarse
  `pandorafms` y escuchar en `http://localhost/pandora_console/`.
- Cargar el `.disco` necesario desde **Management → Discovery → Manage disco
  packages**.
- Crear las credenciales, agentes, módulos, tareas y diapositivas/diagramas que
  pida el guión. Si no hay datos reales del sistema a monitorizar, usar un
  mock/Docker o datos de demo coherentes.
- Dejar claro en el `README.md` qué datos son de ejemplo.
- Refrescar timestamps, estados y contadores justo antes de grabar para que no
  aparezcan módulos "unknown", avisos de servidor ni errores de demo.
- Ver detalles y errores conocidos de Pandora en
  `references/pandora-demo-and-slides.md`.

### 3. Grabar la sesión real con el cursor del sistema

La grabación se hace sobre un display X con el cursor real configurado en el
equipo. Procedimiento recomendado:

1. Usar un display X dedicado (Xvfb) o el display real `:0` si se acepta grabar
   el escritorio. El cursor debe ser el tema y tamaño configurados en el equipo.
2. Abrir Chrome/Chromium en modo kiosco a 1920×1080 en ese display.
3. Controlar la interfaz con Playwright y mover el cursor real con `xdotool`.
   Playwright no mueve el cursor del sistema por sí solo.
4. Grabar con `ffmpeg -f x11grab -framerate 30 -video_size 1920x1080 -i :99.0
   -draw_mouse 1 ...` (o el display que se use).
5. Anotar el instante real de inicio y fin de cada escena mientras se graba.

El procedimiento completo, los helpers de ratón/teclado, el arranque de Xvfb con
el tema de cursor del sistema y el mapeo de coordenadas están en
`references/real-cursor-recording.md`. Los scripts de apoyo son
`scripts/start-xvfb.sh` y `scripts/record-x11.sh`.

**Importante:** no usar un cursor dibujado con CSS/DOM. El cursor que se ve en
el vídeo debe ser el real del X server, capturado por `x11grab`.

### 4. Diapositivas interactivas con estética Pandora (si no hay vista real)

Cuando una parte no se pueda mostrar en la interfaz real (por ejemplo, un árbol
que depende de un cloud sin acceso), usar una diapositiva HTML interactiva:

- Plantilla base: `scripts/pandora-slide-template.html`.
- Logo: `assets/pandora-logo.svg`.
- Colores de Pandora FMS: azul oscuro `#0b2a4a`, azul de enlace `#1f6fb2`, verde
  `#00a65a`, fondos `#f4f6f9` y `#ffffff`, texto `#10263d` y gris `#5b7085`.
- Reproducir la estructura visual de la consola: barra superior con logo, menú
  lateral, área de contenido, tarjetas, tablas y estados verde/rojo.
- Incluir elementos realmente interactivos: casillas, interruptores, pestañas,
  botones o campos que respondan al ratón. La diapositiva se graba en directo
  mientras el cursor pulsa esos elementos; no se captura una imagen fija.
- Servir la diapositiva por HTTP (`python3 -m http.server`) y abrirla en el
  navegador del display de grabación.

### 5. Generar las voces

Después de aprobar el guión (y antes o durante la preparación del entorno):

- Escribir un texto de locución por escena, en castellano natural.
- Voces recomendadas de Edge TTS:
  - `es-ES-ElviraNeural` para el cuerpo.
  - `es-ES-AlvaroNeural` para apertura y cierre.
- Velocidad: `+8%` en el cuerpo y `+5%` en apertura/cierre.
- Generar un MP3 por escena con `scripts/gen_audio.py` a partir de un manifiesto
  JSON. El script imprime la duración de cada audio.
- No recortar la voz para ajustarla a una duración fija: si sobra tiempo, se
  ajusta la duración de la escena en la grabación o se recorta texto.

### 6. Montar el vídeo real con la narración

Usar `scripts/mux_screencast.py`:

```bash
python3 scripts/mux_screencast.py \
  --video /tmp/opencode/grabacion/raw.mp4 \
  --timings /tmp/opencode/grabacion/timings.json \
  --out "$HOME/Escritorio/video-<tema>.mp4"
```

`timings.json` indica el inicio real de cada escena en la grabación y su audio:

```json
{
  "scenes": [
    { "name": "01-apertura", "start": 0.0, "audio": "audio/01-apertura.mp3" },
    { "name": "02-como-funciona", "start": 22.4, "audio": "audio/02-como-funciona.mp3" }
  ]
}
```

El script:

- Coloca cada audio en su inicio real (con 300 ms de margen) y rellena con
  silencio hasta la duración de la grabación.
- Recorta el arranque previo si se indica `--trim-start`.
- Fuerza 1920×1080, 30 fps, H.264 yuv420p.
- Aplica `loudnorm` y un fundido de entrada/salida.
- Deja el MP4 final en la ruta indicada (por defecto en `~/Escritorio/`).

### 7. Verificar el resultado

```bash
ffprobe -v error -show_entries format=duration,size \
  -show_entries stream=codec_name,width,height,r_frame_rate,avg_frame_rate,sample_rate,channels \
  -of default=nw=1 "$HOME/Escritorio/video-<tema>.mp4"

ffmpeg -v error -i "$HOME/Escritorio/video-<tema>.mp4" -f null -

ffmpeg -i "$HOME/Escritorio/video-<tema>.mp4" -af volumedetect -f null - 2>&1 \
  | grep -E "mean_volume|max_volume"

ffmpeg -i "$HOME/Escritorio/video-<tema>.mp4" -af silencedetect=noise=-35dB:d=3 -f null - 2>&1 \
  | grep -E "silence_start|silence_end"
```

Checklist:

- [ ] 1920×1080, 30/1 fps, H.264 y AAC 48 kHz estéreo.
- [ ] Grabación real: se ve el ratón real moviéndose, pulsando y escribiendo.
- [ ] Sin portada ni tarjeta final; empieza y termina en contenido.
- [ ] Sin secuencias de imágenes estáticas; las diapositivas, si las hay, son
      interactivas y se graban en vivo.
- [ ] Voz audible, sincronizada y sin silencios largos artificiales.
- [ ] El vídeo está en `~/Escritorio/` salvo indicación contraria.
- [ ] `README.md` con duración, especificaciones, minutado y nota de datos demo.

### 8. Entregar

- Dejar el vídeo final en `~/Escritorio/` (por defecto) o donde indique el
  usuario.
- Crear/actualizar un `README.md` junto al vídeo con duración, resolución, fps,
  códecs, voces, minutado y nota sobre el entorno/datos de demo.
- Si el proyecto tiene guión y chuleta, actualizar la duración final y las
  capturas.

## Convenciones y buenas prácticas

- **Aprobar antes de grabar.** El guión en Markdown es la única fuente de
  verdad. Si cambia algo durante la grabación, se actualiza el guión.
- **Cursor real.** Verificar en un clip de prueba que el cursor grabado es el
  mismo tema y tamaño que el configurado en el equipo. Si no se puede usar un
  display virtual con el tema correcto, grabar el display real `:0`.
- **Coordenadas.** En Chrome kiosco a 1920×1080 las coordenadas de Playwright
  coinciden con las del display. Si hay barras o escalado, usar
  `--force-device-scale-factor=1` y ventana sin bordes.
- **Una sola toma continua.** Si una escena se pasa de tiempo, no se recorta la
  acción: se usa el inicio real para colocar su audio.
- **Diapositivas Pandora.** Si se usan diapositivas, que parezcan parte de la
  consola: logo, colores, menú lateral, tarjetas, tablas y estados. Deben ser
  interactivas.
- **Datos de demo.** Refrescar estados antes de grabar y documentar que son
  datos de ejemplo.
- **Formato de salida:** H.264, `yuv420p`, AAC 192 kbps, 48 kHz estéreo,
  `-movflags +faststart`.

## Errores conocidos y soluciones

| Problema | Causa | Solución |
| --- | --- | --- |
| El cursor no aparece en el vídeo | Se grabó solo la página con Playwright o no se usó `x11grab` con ratón | Grabar el display X con `-draw_mouse 1` y mover el cursor real con `xdotool` |
| El cursor no es el configurado | Display virtual sin el tema del sistema | Copiar `XCURSOR_THEME` y `XCURSOR_SIZE` o grabar el display real `:0` |
| El ratón no se mueve | Solo se usó `page.mouse` de Playwright | Llamar también a `xdotool mousemove` en cada movimiento |
| El vídeo se desincroniza | Se ajustó la narración a tiempos objetivo y no a los reales | Usar los inicios reales de escena en `timings.json` |
| Aparece una portada o cierre | Se añadió una diapositiva de título/despedida | Eliminarla; el vídeo empieza y termina en contenido |
| Se ve una secuencia de fotos | Se montó con imágenes estáticas | Grabar la interfaz real o diapositivas interactivas en vivo |
| Avisos o filas de servidor en Pandora | Datos de demo mal inicializados o tabla AJAX | Revisar `references/pandora-demo-and-slides.md` |
| `edge-tts` no está en el PATH | Instalación en `~/.local/bin` | Llamar a `~/.local/bin/edge-tts` o ajustar el PATH |
| Playwright no graba o no navega a `file://` | Falta su ffmpeg o restricción del navegador | `npx playwright install ffmpeg` y servir HTML por HTTP |

## Recursos de la skill

- `scripts/bootstrap.sh` — comprueba e instala herramientas y skills necesarias.
- `scripts/gen_audio.py` — genera los MP3 de cada escena con Edge TTS.
- `scripts/mux_screencast.py` — alinea la narración con una grabación real y
  genera el MP4 final 1920×1080 a 30 fps.
- `scripts/start-xvfb.sh` — arranca un display virtual de 1920×1080 con el tema
  de cursor del sistema.
- `scripts/record-x11.sh` — graba un display X con `ffmpeg x11grab` incluyendo
  el cursor real.
- `scripts/pandora-slide-template.html` — plantilla de diapositiva interactiva
  con estética Pandora FMS.
- `assets/pandora-logo.svg` — logo de Pandora FMS para las diapositivas.
- `references/real-cursor-recording.md` — grabación real con cursor del sistema,
  Playwright, xdotool y x11grab.
- `references/pandora-demo-and-slides.md` — preparación de Pandora Docker, datos
  de demo y diapositivas interactivas.
- `references/edge-tts.md` — voces, velocidades y generación de audio.
- `references/ffmpeg-recipes.md` — comandos de grabación, mezcla y verificación.
- `references/playwright-capture.md` — captura de pantalla y localización de
  elementos con Playwright (apoyo para la automatización).

## Ejemplo de referencia

El vídeo `~/Escritorio/guiones videos/videos/video-azure-microsoft-compute.mp4`
se grabó con este enfoque: guión en Markdown, sesión real de la consola con ratón
y clics, voces Edge TTS y montaje con ffmpeg. Úsalo como referencia de estructura
y calidad.
