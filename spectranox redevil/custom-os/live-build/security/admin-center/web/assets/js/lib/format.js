// Dates, numbers and names as the pages show them.

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function toDate(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') return new Date(value > 1e11 ? value : value * 1000);
  const text = String(value);
  const date = /^\d{4}-\d{2}-\d{2}$/.test(text) ? new Date(text + 'T00:00:00Z') : new Date(text);
  return Number.isNaN(date.getTime()) ? null : date;
}

const two = (n) => String(n).padStart(2, '0');

export function day(value) {
  const d = toDate(value);
  if (!d) return '';
  const plain = typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
  const dd = plain ? d.getUTCDate() : d.getDate();
  const mm = plain ? d.getUTCMonth() : d.getMonth();
  const yy = plain ? d.getUTCFullYear() : d.getFullYear();
  return dd + ' ' + MONTHS[mm] + ' ' + yy;
}

export function dateTime(value) {
  const d = toDate(value);
  if (!d) return '';
  return day(value) + ', ' + two(d.getHours()) + ':' + two(d.getMinutes());
}

export function ago(value) {
  const d = toDate(value);
  if (!d) return '';
  const seconds = Math.round((Date.now() - d.getTime()) / 1000);
  if (seconds < 0) return dateTime(value);
  if (seconds < 60) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return minutes + ' min ago';
  const hours = Math.round(minutes / 60);
  if (hours < 24) return hours + (hours === 1 ? ' hour ago' : ' hours ago');
  const days = Math.round(hours / 24);
  if (days < 31) return days + (days === 1 ? ' day ago' : ' days ago');
  return day(value);
}

export function daysUntil(value) {
  const d = toDate(value);
  if (!d) return null;
  return Math.ceil((d.getTime() + 86400000 - Date.now()) / 86400000);
}

export function num(value) {
  return typeof value === 'number' ? value.toLocaleString('en-IN') : (value === null || value === undefined ? '' : String(value));
}

export function bytes(value) {
  if (typeof value !== 'number') return '';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = value;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
  return (i === 0 ? n : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + units[i];
}

export function initials(name) {
  const words = String(name || '?').trim().split(/\s+/).filter(Boolean);
  const first = words[0] ? words[0][0] : '?';
  const last = words.length > 1 ? words[words.length - 1][0] : '';
  return (first + last).toUpperCase();
}

export function tone(text) {
  let sum = 0;
  for (const ch of String(text || '')) sum = (sum + ch.charCodeAt(0)) % 6;
  return sum ? 'tone-' + sum : '';
}

export function shortId(id) {
  const text = String(id || '');
  return text.length > 12 ? text.slice(0, 8) + '\u2026' + text.slice(-4) : text;
}

export function plural(n, one, many) {
  return n + ' ' + (n === 1 ? one : (many || one + 's'));
}

export function titleCase(text) {
  const s = String(text || '').replace(/[_.]/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function csvCell(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

export function downloadText(name, text, type = 'text/csv') {
  const blob = new Blob(['\ufeff' + text], { type: type + ';charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
