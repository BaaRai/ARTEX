# Grabación real con el cursor del sistema

El vídeo debe verse como una grabación real de una persona usando la interfaz:
el ratón se mueve, pulsa menús, abre formularios y escribe. El cursor que se ve
en el vídeo **tiene que ser el cursor configurado en el equipo**, no un cursor
dibujado con CSS/DOM.

## Esquema recomendado

1. Display X dedicado (Xvfb) con el tema y tamaño de cursor del usuario.
2. Chrome/Chromium en modo kiosco a 1920×1080 sobre ese display.
3. Playwright controla la página y `xdotool` mueve el cursor real.
4. `ffmpeg -f x11grab ... -draw_mouse 1` graba el display con el cursor real.
5. La narración se mezcla después usando los inicios reales de cada escena.

Si el tema de cursor no se aplica bien en Xvfb, se puede grabar el display real
`:0` en un escritorio dedicado (Chrome en kiosco, sin notificaciones ni otras
ventanas). En ese caso el cursor es exactamente el configurado en el equipo.

## 1. Arrancar el display virtual con el cursor del sistema

```bash
bash scripts/start-xvfb.sh :99
```

El script:

- Lee `org.gnome.desktop.interface cursor-theme` y `cursor-size` con `gsettings`
  (si no hay sesión gráfica, usa `Adwaita` y `24`).
- Arranca `Xvfb :99 -screen 0 1920x1080x24` con `XCURSOR_THEME` y
  `XCURSOR_SIZE`.
- Imprime las variables que deben exportarse en Chrome y en la grabación.

Exporta en la shell de trabajo:

```bash
export DISPLAY=:99
export XCURSOR_THEME=Adwaita   # el valor que imprima start-xvfb.sh
export XCURSOR_SIZE=24         # el valor que imprima start-xvfb.sh
```

Para comprobar que el cursor virtual es el correcto, graba 3 segundos y revisa
un fotograma:

```bash
bash scripts/record-x11.sh /tmp/opencode/prueba-cursor.mp4 :99 3 &
sleep 1
DISPLAY=:99 xdotool mousemove 960 540
sleep 1
ffmpeg -y -ss 1.5 -i /tmp/opencode/prueba-cursor.mp4 -frames:v 1 /tmp/opencode/prueba-cursor.png
```

Si el aspecto del cursor no coincide, usa el display real `:0` o ajusta
`XCURSOR_THEME`/`XCURSOR_SIZE` al valor exacto del escritorio.

## 2. Lanzar Chrome en kiosco con Playwright

Node.js con el módulo de Playwright:

```js
const { chromium } = require('playwright');

const browser = await chromium.launch({
  channel: 'chrome',
  headless: false,
  env: { ...process.env, DISPLAY: ':99' },
  args: [
    '--kiosk',
    '--window-size=1920,1080',
    '--window-position=0,0',
    '--force-device-scale-factor=1',
    '--no-first-run',
    '--disable-infobars',
    '--disable-session-crashed-bubble',
  ],
});
const context = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
const page = await context.newPage();
```

En Chrome kiosco a 1920×1080 sin barras, las coordenadas de la página coinciden
con las del display X. Si se usa otra ventana, restar el offset de la ventana.

## 3. Mover el ratón real con xdotool

Playwright mueve el ratón de la página (`page.mouse.move`), pero **no mueve el
cursor del sistema**. Hay que moverlo también con `xdotool` para que se vea en
la grabación:

```js
const { execFileSync } = require('child_process');
const DISPLAY = process.env.DISPLAY || ':99';

function xdo(args) {
  execFileSync('xdotool', args, { env: { ...process.env, DISPLAY } });
}

let mousePos = { x: 960, y: 540 };

async function moveTo(page, x, y, duration = 500) {
  const start = mousePos;
  const steps = Math.max(10, Math.floor(duration / 18));
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const ease = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
    const cx = start.x + (x - start.x) * ease;
    const cy = start.y + (y - start.y) * ease;
    xdo(['mousemove', String(Math.round(cx)), String(Math.round(cy))]);
    await page.mouse.move(cx, cy); // eventos hover de la página
    await new Promise(r => setTimeout(r, 18));
  }
  mousePos = { x, y };
}

async function clickLocator(page, locator) {
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  await moveTo(page, x, y, 450);
  await new Promise(r => setTimeout(r, 120));
  xdo(['mousemove', String(Math.round(x)), String(Math.round(y))]);
  await page.mouse.click(x, y);
}
```

- Usa `page.keyboard.type` para escribir en los campos; el cursor real ya está
  sobre el campo.
- Antes de un clic, espera 100–200 ms.
- Si se usa `xdotool click 1` en lugar de `page.mouse.click`, comprueba que la
  ventana tiene el foco; `page.mouse.click` es más fiable para la página y el
  cursor visual queda en el mismo punto.

Para teclado y atajos (Ctrl+A, Backspace, etc.) funciona `page.keyboard`.

## 4. Grabar el display con el cursor real

Con el display virtual `:99` ya arrancado y Chrome abierto:

```bash
bash scripts/record-x11.sh /tmp/opencode/grabacion/raw.mp4 :99
```

El script ejecuta:

```bash
ffmpeg -y -f x11grab -framerate 30 -video_size 1920x1080 \
  -draw_mouse 1 -i :99.0 \
  -c:v libx264 -preset ultrafast -crf 18 -pix_fmt yuv420p \
  /tmp/opencode/grabacion/raw.mp4
```

- `-draw_mouse 1` incluye el cursor real del X server.
- La salida ya es 1920×1080 a 30 fps; no hace falta convertir de 25 a 30 fps.
- Para parar, `Ctrl-C` o `kill -INT` al proceso de ffmpeg.
- Si se graba el display real, usar `:0.0` (y `DISPLAY=:0`).

## 5. Anotar los inicios de escena

Mientras se graba, registrar el instante en segundos en que empieza cada escena
(desde el inicio de la grabación). Por ejemplo, un archivo `timings.json`:

```json
{
  "scenes": [
    { "name": "01-apertura", "start": 0.0, "audio": "audio/01-apertura.mp3" },
    { "name": "02-como-funciona", "start": 22.4, "audio": "audio/02-como-funciona.mp3" }
  ]
}
```

Si una escena se pasa de duración, no se recorta la acción: se usa su inicio
real y se deja el silencio necesario.

## 6. Mezclar narración y vídeo

```bash
python3 scripts/mux_screencast.py \
  --video /tmp/opencode/grabacion/raw.mp4 \
  --timings /tmp/opencode/grabacion/timings.json \
  --out "$HOME/Escritorio/video-tema.mp4"
```

El script alinea los audios con los inicios reales, normaliza el volumen, aplica
los fundidos y garantiza 1920×1080 a 30 fps.

## 7. Verificación rápida

```bash
ffprobe -v error -show_entries format=duration,size \
  -show_entries stream=codec_name,width,height,r_frame_rate,avg_frame_rate \
  -of default=nw=1 "$HOME/Escritorio/video-tema.mp4"

ffmpeg -y -ss 5 -i "$HOME/Escritorio/video-tema.mp4" -frames:v 1 /tmp/fotograma.png
```

Abre el fotograma y comprueba que:

- Se ve la interfaz real o la diapositiva interactiva.
- El cursor es el del sistema y está en una posición coherente.
- No hay avisos de error, filas de servidor ni pantallas de carga largas.

## Si no se puede usar Xvfb

- Instala `xvfb` y `xdotool` con `scripts/bootstrap.sh` o con
  `sudo apt-get install -y xvfb xdotool x11-utils`.
- Si no hay permisos, graba el display real `:0` con Chrome en kiosco en un
  escritorio despejado y `ffmpeg -f x11grab -draw_mouse 1 -i :0.0`.
- No uses un cursor dibujado en la página: el requisito es el cursor real del
  equipo.
