# Fonts

The console names two families in `../css/tokens.css`, the same as the Skills Uprise admin panel:

| Use | Family | File here | Falls back to |
|---|---|---|---|
| Text | Inter | `Inter-Variable.woff2` (weights 100 to 900, optical sizes 14 to 32) | Segoe UI Variable, Segoe UI, the system font, Roboto |
| Headings and figures | Sora | `Sora-Variable.woff2` (weights 100 to 800) | Inter, Segoe UI Variable Display, the system font |

`fonts.css` declares them. Nothing is fetched from another site: the console's security policy
allows fonts from its own server only.

## Where the files came from (2026-12-23)

| File here | Downloaded from | Version | Size | SHA-256 of the file here |
|---|---|---|---|---|
| `Inter-Variable.woff2` | `https://raw.githubusercontent.com/rsms/inter/v4.1/docs/font-files/InterVariable.woff2` (the Inter project, release tag v4.1) | 4.001 | 352,240 bytes | `693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3` |
| `Sora-Variable.woff2` | `https://raw.githubusercontent.com/google/fonts/main/ofl/sora/Sora%5Bwght%5D.ttf` (Google Fonts, 111,400 bytes, SHA-256 `84ff7096ae3ec6c8be47d906d1a0ba4de7f2ce78c615275c77301964a316e16c`), converted to WOFF2 with fonttools 4.65 | 2.000 | 49,384 bytes | `967a2557e9eb147142102e5554b0e3b3c033e334c64d9ea6a8a21b25d8fdd156` |
| `LICENSE-Inter.txt` | `https://raw.githubusercontent.com/rsms/inter/v4.1/LICENSE.txt` | | 4,380 bytes | |
| `LICENSE-Sora.txt` | `https://raw.githubusercontent.com/google/fonts/main/ofl/sora/OFL.txt` | | 4,385 bytes | |

The conversion of Sora changed nothing that is drawn: every table and every glyph outline is the
same, only the digital-signature table (`DSIG`, which WOFF2 does not carry) was left out.

Both families are licensed under the SIL Open Font License 1.1: they may be used, shipped and
served with the console as long as the licence files stay with them and the fonts are not sold on
their own.

To use other fonts, put their files here, change the two rules in `fonts.css`, and change `--font`
and `--display` in `../css/tokens.css`.
