# Edge TTS — voces para vídeos

> Genera las voces **después de que el guión esté aprobado**. El texto de cada
> escena debe coincidir con la locución del Markdown aprobado.

Edge TTS usa las voces neuronales de Microsoft Edge. Necesita conexión a
Internet para generar el audio.

## Instalación

```bash
pip3 install --user edge-tts
```

El binario suele quedar en `~/.local/bin/edge-tts`. Si no está en el `PATH`, la
skill lo busca ahí automáticamente.

## Voces en español recomendadas

| Voz | Género | Uso recomendado |
| --- | --- | --- |
| `es-ES-ElviraNeural` | Femenina | Cuerpo del vídeo, explicaciones largas |
| `es-ES-AlvaroNeural` | Masculina | Apertura, cierre o refuerzos |
| `es-ES-XimenaNeural` | Femenina | Alternativa |

Listar todas las voces:

```bash
edge-tts --list-voices | grep -i "es-ES"
```

## Velocidad

| Parte | Rate |
| --- | --- |
| Cuerpo | `+8%` |
| Apertura / cierre | `+5%` |

Si el audio queda demasiado largo, sube ligeramente el rate antes de recortar
texto. Si suena atropellado, baja a `+0%` o `+3%`.

## Generar un audio suelto

```bash
edge-tts \
  --voice es-ES-ElviraNeural \
  --rate "+8%" \
  --text "El plugin se conecta a Azure y consulta dos APIs." \
  --write-media audio/02-como-funciona.mp3
```

## Generar todos los audios de un proyecto

Usar el script de la skill con un manifiesto:

```bash
python3 ~/.agents/skills/video-generation-with-voice/scripts/gen_audio.py audio-manifest.json
```

El manifiesto:

```json
{
  "output_dir": "audio",
  "scenes": [
    {
      "name": "01-apertura",
      "voice": "es-ES-AlvaroNeural",
      "rate": "+5%",
      "text": "Bienvenidos. Hoy vamos a ver..."
    }
  ]
}
```

El script imprime la duración de cada audio y el total. Esa duración es la que
manda en el montaje: no recortes el audio para ajustarlo a un tiempo fijo.

## Comprobar duración

```bash
ffprobe -v error -show_entries format=duration \
  -of default=nw=1:nk=1 audio/01-apertura.mp3
```

## Consejos de locución

- Escribe frases cortas y naturales, como si lo explicaras en voz alta.
- Evita leer literalmente todos los campos de la pantalla; explica qué se ve y
  por qué importa.
- Deja los términos técnicos tal cual (`Instance explorer`, `Reader`, `Tentacle`)
  y comprueba cómo suenan si son críticos.
- No uses signos raros ni emoticonos en el texto: el TTS los puede leer.
- Si un término se pronuncia mal, escribe una variante fonética sencilla entre
  paréntesis o reformula la frase.
