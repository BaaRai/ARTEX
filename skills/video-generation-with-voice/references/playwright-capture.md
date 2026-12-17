# Captura de interfaz con Playwright

> **Uso:** esta referencia es de apoyo para inspeccionar la interfaz y localizar
> elementos. El vídeo final **no** se monta con capturas estáticas: se graba en
> real con el cursor del sistema (ver `real-cursor-recording.md`).

Para capturar pantallas reales a 1920×1080 y 30 fps. La skill `playwright-cli`
tiene la referencia completa de comandos; aquí están los pasos habituales.

## Preparar la sesión

```bash
playwright-cli open --browser=chrome
playwright-cli resize 1920 1080
playwright-cli goto "http://localhost/pandora_console/"
```

Si hace falta login, rellenar usuario y contraseña y esperar a que cargue la
consola. Cerrar diálogos y avisos iniciales.

## Capturar una pantalla

```bash
playwright-cli --raw snapshot
playwright-cli screenshot --filename="/ruta/imagen.png"
```

Antes de capturar:

- Comprobar que el zoom del navegador está al 100 %.
- Esperar a que los datos estén cargados (`sleep 2` o esperar a un selector).
- Cerrar modales, notificaciones y paneles de filtros que no aporten.

## Ocultar elementos que distraen

Con JavaScript antes de la captura:

```bash
# Ocultar una fila concreta de una tabla
playwright-cli --raw eval "(() => {
  [...document.querySelectorAll('tr')].forEach(tr => {
    if (tr.innerText.includes('texto a ocultar')) tr.style.display = 'none';
  });
  return 'ok';
})()"

# Ocultar un aviso por texto
playwright-cli --raw eval "(() => {
  [...document.querySelectorAll('table')].forEach(t => {
    if (t.innerText.includes('texto del aviso')) t.style.display = 'none';
  });
  return 'ok';
})()"
```

Usar esto solo para limpiar la captura, no para falsear datos.

## Datos de demo

Si la interfaz muestra datos de demostración:

- Refrescar timestamps/estado justo antes de capturar para que no aparezcan
  como "unknown" o "hace X minutos".
- Si hay eventos de prueba que ensucian la pantalla, limpiarlos antes.
- Dejar constancia en el `README.md` del vídeo de que son datos de ejemplo.

## Diapositivas HTML

Playwright puede no navegar a `file://`. Servir la carpeta por HTTP:

```bash
cd /ruta/diapositivas
python3 -m http.server 8099 >/tmp/http.log 2>&1 &
```

Y abrir:

```bash
playwright-cli goto "http://127.0.0.1:8099/slides.html?slide=1"
playwright-cli screenshot --filename="/ruta/slide1.png"
```

Para diapositivas interactivas se usa `scripts/pandora-slide-template.html`; se graban en vivo, no se capturan como imágenes fijas para el vídeo.

## Alternar entre estados de la misma pantalla

Si se quiere mostrar una parte superior y otra inferior de la misma página, se
pueden capturar dos imágenes y usarlas en **escenas distintas**. No unirlas en
una sola escena con `concat` de ffmpeg (ver `ffmpeg-recipes.md`).

```bash
playwright-cli goto "http://localhost/..."
playwright-cli eval "window.scrollTo(0, 0)"
playwright-cli screenshot --filename="escena-arriba.png"

playwright-cli eval "window.scrollTo(0, 500)"
playwright-cli screenshot --filename="escena-abajo.png"
```

## Cerrar la sesión

```bash
playwright-cli close
```
