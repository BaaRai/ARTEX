// Profile pictures: a person's picture or, without one, their initials; and the dialog that
// changes a picture. The picture is cropped to a square and made 256 pixels wide here, in the
// browser, then sent as a JPEG: that keeps uploads small and drops what a camera writes into a
// photo (where and when it was taken). The console keeps it on the Bunny CDN and shows it only to
// signed-in administrators, from its own address (/api/pictures/...), never a public link.
import { h, clear } from './dom.js';
import * as ui from './ui.js';
import { initials, tone } from './format.js';

const SIDE = 256;
const MAX_INPUT = 15 * 1024 * 1024;

// kind: 'admin' or 'user'; size: '' (36 px), 'sm' (26 px) or 'lg' (58 px).
export function avatar(person, kind, size = '') {
  const name = person.name || person.email || '?';
  const cls = 'avatar' + (size ? ' ' + size : '');
  if (person.picture) {
    return h('img', { class: cls + ' pic', src: '/api/pictures/' + kind + '/' + encodeURIComponent(person.id) + '?v=' + person.picture,
      alt: '', decoding: 'async', loading: 'lazy', draggable: 'false' });
  }
  return h('span', { class: cls + ' ' + tone(person.email || name), 'aria-hidden': 'true' }, initials(name));
}

async function bitmapOf(file) {
  if (window.createImageBitmap) {
    try { return await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch (e) { /* older browsers: below */ }
  }
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.decoding = 'async';
    img.src = url;
    await img.decode();
    return img;
  } finally {
    URL.revokeObjectURL(url);
  }
}

// The middle square of the picture, SIDE pixels wide, on white (a transparent PNG has no black).
function square(source) {
  const w = source.width, hgt = source.height;
  const side = Math.min(w, hgt);
  const canvas = document.createElement('canvas');
  canvas.width = SIDE; canvas.height = SIDE;
  const g = canvas.getContext('2d');
  g.fillStyle = '#ffffff';
  g.fillRect(0, 0, SIDE, SIDE);
  g.imageSmoothingQuality = 'high';
  g.drawImage(source, (w - side) / 2, (hgt - side) / 2, side, side, 0, 0, SIDE, SIDE);
  return canvas;
}

// opts: title, person (with picture), kind, save(base64) -> Promise<tag>, remove() -> Promise, done(tag)
export function pictureDialog(opts) {
  let canvas = null;
  const preview = h('div', { class: 'picpreview' }, avatar(opts.person, opts.kind, 'xl'));
  const problem = h('p', { class: 'formerror', role: 'alert', hidden: true });
  const input = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp,image/gif', class: 'sr' });
  const say = (text) => { problem.textContent = text; problem.hidden = !text; };
  const choose = ui.btn('Choose a picture', { icon: 'upload', onclick: () => input.click() });
  input.addEventListener('change', async () => {
    const file = input.files && input.files[0];
    input.value = '';
    if (!file) return;
    say('');
    if (!/^image\//.test(file.type)) { say('Choose a picture: a PNG, JPEG, WebP or GIF file.'); return; }
    if (file.size > MAX_INPUT) { say('That file is larger than 15 MB. Choose a smaller picture.'); return; }
    try {
      canvas = square(await bitmapOf(file));
    } catch (e) {
      say('That picture could not be opened. Try another one.');
      return;
    }
    canvas.className = 'avatar xl pic';
    clear(preview, canvas);
    saveBtn.disabled = false;
  });
  const saveBtn = ui.btn('Save picture', { primary: true, disabled: true, onclick: async () => {
    if (!canvas) return;
    saveBtn.disabled = true;
    say('');
    try {
      const data = canvas.toDataURL('image/jpeg', 0.9).split(',')[1];
      const tag = await opts.save(data);
      panel.close();
      ui.toast('Picture saved');
      opts.done(tag);
    } catch (err) {
      saveBtn.disabled = false;
      say(err.message || 'The picture could not be saved.');
    }
  } });
  const removeBtn = opts.person.picture ? ui.btn('Remove picture', { danger: true, onclick: async () => {
    removeBtn.disabled = true;
    try {
      await opts.remove();
      panel.close();
      ui.toast('Picture removed');
      opts.done(null);
    } catch (err) {
      removeBtn.disabled = false;
      say(err.message || 'The picture could not be removed.');
    }
  } }) : null;
  const panel = ui.panel({
    title: opts.title || 'Profile picture',
    subtitle: 'The middle square of the picture is used, 256 pixels wide. Administrators of this console see it.',
    body: h('div', { class: 'picdialog' }, preview, h('div', { class: 'picactions' }, choose, input), problem),
    footer: () => [saveBtn, removeBtn, ui.btn('Cancel', { subtle: true, onclick: () => panel.close() })],
  });
  return panel;
}
