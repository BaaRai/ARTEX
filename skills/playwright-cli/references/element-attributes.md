# Memeriksa atribut elemen

Jika snapshot tidak menampilkan atribut `id`, `class`, `data-*`, atau properti DOM lainnya pada sebuah elemen, gunakan `eval` untuk memeriksanya.

## Contoh

```bash
playwright-cli snapshot
# snapshot shows a button as e7 but doesn't reveal its id or data attributes

# get the element's id
playwright-cli eval "el => el.id" e7

# get all CSS classes
playwright-cli eval "el => el.className" e7

# get a specific attribute
playwright-cli eval "el => el.getAttribute('data-testid')" e7
playwright-cli eval "el => el.getAttribute('aria-label')" e7

# get a computed style property
playwright-cli eval "el => getComputedStyle(el).display" e7
```
