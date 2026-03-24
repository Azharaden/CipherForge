/**
 * app.js — CipherForge Web App Frontend Logic
 * Handles: tabs, encrypt/decrypt, file upload/download, image preview
 */

// ─── State ────────────────────────────────────────────────────────────────────
const state = {
  encFile:       null,   // { bytes: Uint8Array, name, mime }
  lastEncResult: null,   // latest encrypt response
  lastDecResult: null,   // latest decrypt response
};

// ─── DOM Helpers ─────────────────────────────────────────────────────────────
const $  = (sel, ctx = document) => ctx.querySelector(sel);
const $$ = (sel, ctx = document) => [...ctx.querySelectorAll(sel)];

function show(el) { if (el) el.style.display = ''; }
function hide(el) { if (el) el.style.display = 'none'; }

function setStatus(el, msg, type = 'ok') {
  if (!el) return;
  el.textContent = msg;
  el.className   = `status-msg ${type}`;
  if (type !== 'err') setTimeout(() => { el.className = 'status-msg'; }, 7000);
}

function setLoading(btn, loading) {
  if (!btn) return;
  btn.disabled = loading;
  btn.classList.toggle('loading', loading);
}

function copyText(text) {
  navigator.clipboard.writeText(text).catch(() => {
    const el = document.createElement('textarea');
    el.value = text; document.body.appendChild(el);
    el.select(); document.execCommand('copy');
    document.body.removeChild(el);
  });
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a   = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function b64toBlob(b64, mime = 'application/octet-stream') {
  const byteStr = atob(b64);
  const arr     = new Uint8Array(byteStr.length);
  for (let i = 0; i < byteStr.length; i++) arr[i] = byteStr.charCodeAt(i);
  return new Blob([arr], { type: mime });
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024*1024) return `${(n/1024).toFixed(1)} KB`;
  return `${(n/1024/1024).toFixed(2)} MB`;
}

// ─── Tabs ─────────────────────────────────────────────────────────────────────
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.tab;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    const panel = document.getElementById('panel-' + target);
    if (panel) { panel.classList.add('active'); panel.classList.add('reveal'); }
  });
});

// ─── Mode Pills ───────────────────────────────────────────────────────────────
document.querySelectorAll('.mode-pill').forEach(pill => {
  pill.addEventListener('click', () => {
    const group = pill.closest('.mode-pills');
    group.querySelectorAll('.mode-pill').forEach(p => p.classList.remove('sel'));
    pill.classList.add('sel');
  });
});

function getSelectedMode(panelId) {
  const panel = document.getElementById(panelId);
  const sel   = panel ? panel.querySelector('.mode-pill.sel') : null;
  return sel ? sel.dataset.mode : 'CBC';
}

// ─── Key Management ───────────────────────────────────────────────────────────
async function generateKey(targetInputId) {
  try {
    const res  = await fetch('/api/generate-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bits: 128 }),
    });
    const data = await res.json();
    if (data.sukses) {
      document.getElementById(targetInputId).value = data.key_hex;
    }
  } catch (e) {
    console.error('Generate key failed:', e);
  }
}

function toggleKeyVisibility(inputId, btnId) {
  const input = document.getElementById(inputId);
  const btn   = document.getElementById(btnId);
  if (!input) return;
  if (input.type === 'password') {
    input.type = 'text';
    if (btn) btn.textContent = '🙈';
  } else {
    input.type = 'password';
    if (btn) btn.textContent = '👁';
  }
}

// ─── File Drop Zone ───────────────────────────────────────────────────────────
function initDropzone(dzId, fileInputId, labelId, previewId, onLoad) {
  const dz    = document.getElementById(dzId);
  const fi    = document.getElementById(fileInputId);
  const lbl   = document.getElementById(labelId);
  const prev  = previewId ? document.getElementById(previewId) : null;

  if (!dz || !fi) return;

  dz.addEventListener('click', () => fi.click());
  fi.addEventListener('change', () => handleFile(fi.files[0]));

  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('loaded'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('loaded'));
  dz.addEventListener('drop', e => {
    e.preventDefault();
    if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
  });

  function handleFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = evt => {
      const arrayBuf = evt.target.result;
      const bytes    = new Uint8Array(arrayBuf);
      state.encFile  = { bytes, name: file.name, mime: file.type || 'application/octet-stream' };
      dz.classList.add('loaded');
      if (lbl) lbl.textContent = `✓  ${file.name}  (${formatBytes(bytes.length)})`;
      if (prev && file.type.startsWith('image/')) {
        prev.src = URL.createObjectURL(file);
        prev.style.display = 'block';
      }
      if (onLoad) onLoad(state.encFile);
    };
    reader.readAsArrayBuffer(file);
  }
}

// ─── ENCRYPT — TEXT ───────────────────────────────────────────────────────────
async function encryptText() {
  const key  = document.getElementById('enc-text-key').value.trim();
  const mode = getSelectedMode('panel-text');
  const text = document.getElementById('enc-text-input').value;
  const btn  = document.getElementById('enc-text-btn');
  const stat = document.getElementById('enc-text-status');
  const out  = document.getElementById('enc-text-out');

  if (!key)  return setStatus(stat, '⚠ Key tidak boleh kosong', 'err');
  if (!text) return setStatus(stat, '⚠ Plaintext tidak boleh kosong', 'err');

  setLoading(btn, true);

  try {
    const res  = await fetch('/api/encrypt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, mode, type: 'text', text }),
    });
    const data = await res.json();

    if (!data.sukses) return setStatus(stat, '✖ ' + data.error, 'err');

    state.lastEncResult = data;
    renderEncOutput('text', data);
    out.classList.add('show', 'reveal');
    setStatus(stat, `✓ Enkripsi berhasil · ${formatBytes(data.ukuran_asli)} → ${formatBytes(data.ukuran_terenkripsi)}`, 'ok');

  } catch (e) {
    setStatus(stat, '✖ Gagal terhubung ke server: ' + e.message, 'err');
  } finally {
    setLoading(btn, false);
  }
}

// ─── ENCRYPT — FILE ───────────────────────────────────────────────────────────
async function encryptFile() {
  const key  = document.getElementById('enc-file-key').value.trim();
  const mode = getSelectedMode('panel-file');
  const btn  = document.getElementById('enc-file-btn');
  const stat = document.getElementById('enc-file-status');
  const out  = document.getElementById('enc-file-out');

  if (!key)            return setStatus(stat, '⚠ Key tidak boleh kosong', 'err');
  if (!state.encFile)  return setStatus(stat, '⚠ Pilih file .txt terlebih dahulu', 'err');

  setLoading(btn, true);

  try {
    const formData = new FormData();
    formData.append('key',  key);
    formData.append('mode', mode);
    formData.append('type', 'file');
    const blob = new Blob([state.encFile.bytes], { type: state.encFile.mime });
    formData.append('file', blob, state.encFile.name);

    const res  = await fetch('/api/encrypt', { method: 'POST', body: formData });
    const data = await res.json();

    if (!data.sukses) return setStatus(stat, '✖ ' + data.error, 'err');

    state.lastEncResult = data;
    renderEncOutput('file', data);
    out.classList.add('show', 'reveal');
    setStatus(stat, `✓ File terenkripsi · ${formatBytes(data.ukuran_asli)} → ${formatBytes(data.ukuran_terenkripsi)}`, 'ok');

  } catch (e) {
    setStatus(stat, '✖ ' + e.message, 'err');
  } finally {
    setLoading(btn, false);
  }
}

// ─── ENCRYPT — IMAGE ──────────────────────────────────────────────────────────
async function encryptImage() {
  const key  = document.getElementById('enc-img-key').value.trim();
  const mode = getSelectedMode('panel-image');
  const btn  = document.getElementById('enc-img-btn');
  const stat = document.getElementById('enc-img-status');
  const out  = document.getElementById('enc-img-out');

  if (!key)           return setStatus(stat, '⚠ Key tidak boleh kosong', 'err');
  if (!state.encFile) return setStatus(stat, '⚠ Pilih gambar terlebih dahulu', 'err');

  setLoading(btn, true);

  try {
    const formData = new FormData();
    formData.append('key',  key);
    formData.append('mode', mode);
    formData.append('type', 'image');
    const blob = new Blob([state.encFile.bytes], { type: state.encFile.mime });
    formData.append('file', blob, state.encFile.name);

    const res  = await fetch('/api/encrypt', { method: 'POST', body: formData });
    const data = await res.json();

    if (!data.sukses) return setStatus(stat, '✖ ' + data.error, 'err');

    state.lastEncResult = data;
    renderEncOutput('image', data);
    out.classList.add('show', 'reveal');
    setStatus(stat, `✓ Gambar terenkripsi · ${formatBytes(data.ukuran_asli)} → ${formatBytes(data.ukuran_terenkripsi)}`, 'ok');

  } catch (e) {
    setStatus(stat, '✖ ' + e.message, 'err');
  } finally {
    setLoading(btn, false);
  }
}

// ─── Render Encrypt Output ────────────────────────────────────────────────────
function renderEncOutput(tabType, data) {
  const pfx = `enc-${tabType}`;

  // IV / Nonce
  const ivEl = document.getElementById(pfx + '-out-iv');
  if (ivEl) {
    ivEl.value = data.mode === 'CBC'
      ? (data.iv_hex    || '')
      : (data.nonce_hex || '');
    document.getElementById(pfx + '-out-iv-label').textContent =
      data.mode === 'CBC' ? 'IV (CBC)' : 'Nonce (CTR)';
  }

  // Ciphertext hex
  const ctEl = document.getElementById(pfx + '-out-ct');
  if (ctEl) ctEl.value = data.ciphertext_hex || '';

  // Stats
  const statsEl = document.getElementById(pfx + '-out-stats');
  if (statsEl) {
    statsEl.innerHTML = `
      <div class="stat-chip">Mode: <span>${data.mode}</span></div>
      <div class="stat-chip">Original: <span>${formatBytes(data.ukuran_asli)}</span></div>
      <div class="stat-chip">Encrypted: <span>${formatBytes(data.ukuran_terenkripsi)}</span></div>
      <div class="stat-chip">Type: <span>${data.tipe}</span></div>
    `;
  }
}

// ─── DECRYPT ─────────────────────────────────────────────────────────────────
async function decryptData() {
  const key      = document.getElementById('dec-key').value.trim();
  const mode     = getSelectedMode('panel-decrypt');
  const ct_hex   = document.getElementById('dec-ct').value.trim();
  const iv_nonce = document.getElementById('dec-iv').value.trim();
  const outType  = document.getElementById('dec-out-type').value;
  const mime     = document.getElementById('dec-mime').value.trim() || 'text/plain';
  const btn      = document.getElementById('dec-btn');
  const stat     = document.getElementById('dec-status');
  const out      = document.getElementById('dec-out');

  if (!key)      return setStatus(stat, '⚠ Key tidak boleh kosong', 'err');
  if (!ct_hex)   return setStatus(stat, '⚠ Ciphertext tidak boleh kosong', 'err');
  if (!iv_nonce) return setStatus(stat, '⚠ IV / Nonce tidak boleh kosong', 'err');

  setLoading(btn, true);

  try {
    const body = {
      key,
      mode,
      ciphertext_hex: ct_hex,
      type:     outType,
      mime_type: mime,
      filename: 'decrypted',
    };
    if (mode === 'CBC') body.iv_hex    = iv_nonce;
    else                body.nonce_hex = iv_nonce;

    const res  = await fetch('/api/decrypt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();

    if (!data.sukses) return setStatus(stat, '✖ ' + data.error, 'err');

    state.lastDecResult = data;
    renderDecOutput(data, outType, mime);
    out.classList.add('show', 'reveal');
    setStatus(stat, `✓ Dekripsi berhasil · ${formatBytes(data.ukuran)}`, 'ok');

  } catch (e) {
    setStatus(stat, '✖ ' + e.message, 'err');
  } finally {
    setLoading(btn, false);
  }
}

function renderDecOutput(data, outType, mime) {
  const txtWrap = document.getElementById('dec-out-txt');
  const imgWrap = document.getElementById('dec-out-img');
  const filWrap = document.getElementById('dec-out-file');

  // Hide all first
  [txtWrap, imgWrap, filWrap].forEach(el => { if (el) el.style.display = 'none'; });

  if (outType === 'text') {
    document.getElementById('dec-out-txt-val').value = data.plaintext || '';
    if (txtWrap) txtWrap.style.display = '';

  } else if (outType === 'image') {
    const img = document.getElementById('dec-out-img-el');
    if (img && data.plaintext_b64) {
      img.src = `data:${mime};base64,${data.plaintext_b64}`;
      img.style.display = 'block';
    }
    if (imgWrap) imgWrap.style.display = '';

  } else {
    // File
    if (filWrap) {
      filWrap.style.display = '';
      document.getElementById('dec-out-file-info').textContent =
        `${formatBytes(data.ukuran)} — siap diunduh`;
    }
  }
}

// ─── Download helpers ─────────────────────────────────────────────────────────

function downloadEncResult() {
  if (!state.lastEncResult) return;
  const d = state.lastEncResult;
  const jsonStr = JSON.stringify({
    version:        '1.0',
    algorithm:      'CipherForge-CBC/CTR',
    mode:           d.mode,
    type:           d.type,
    mime_type:      d.mime_type,
    filename:       d.filename,
    iv_hex:         d.iv_hex,
    nonce_hex:      d.nonce_hex,
    ciphertext_hex: d.ciphertext_hex,
    ciphertext_b64: d.ciphertext_b64,
  }, null, 2);
  downloadBlob(new Blob([jsonStr], { type: 'application/json' }), 'encrypted.cf');
}

function downloadDecResult() {
  const d = state.lastDecResult;
  if (!d || !d.plaintext_b64) return;
  const mime     = d.mime_type || 'application/octet-stream';
  const filename = d.filename  || 'decrypted';
  downloadBlob(b64toBlob(d.plaintext_b64, mime), filename);
}

function downloadDecImage() {
  const d = state.lastDecResult;
  if (!d || !d.plaintext_b64) return;
  const mime = d.mime_type || 'image/png';
  const ext  = mime.split('/')[1] || 'bin';
  downloadBlob(b64toBlob(d.plaintext_b64, mime), `decrypted.${ext}`);
}

// ─── Paste from Encrypt ───────────────────────────────────────────────────────
function pasteToDecrypt(tabType) {
  const d = state.lastEncResult;
  if (!d) { alert('Belum ada hasil enkripsi. Enkripsi data dulu!'); return; }

  document.getElementById('dec-ct').value = d.ciphertext_hex || '';
  document.getElementById('dec-iv').value = d.mode === 'CBC'
    ? (d.iv_hex    || '')
    : (d.nonce_hex || '');
  document.getElementById('dec-mime').value = d.mime_type || 'text/plain';

  // Set mode pills
  document.querySelectorAll('#panel-decrypt .mode-pill').forEach(p => {
    p.classList.toggle('sel', p.dataset.mode === d.mode);
  });

  // Set output type
  const typeEl = document.getElementById('dec-out-type');
  if (typeEl) typeEl.value = d.type || 'text';

  // Switch to decrypt tab
  document.querySelector('[data-tab="decrypt"]').click();

  // Copy key hint
  const encKeyMap = { 'text': 'enc-text-key', 'file': 'enc-file-key', 'image': 'enc-img-key' };
  const encKey = document.getElementById(encKeyMap[d.type] || 'enc-text-key');
  if (encKey && encKey.value) {
    document.getElementById('dec-key').value = encKey.value;
  }
}

// ─── Init ─────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {

  // Init dropzones
  initDropzone('dz-file', 'fi-file', 'fn-file', null,     null);
  initDropzone('dz-img',  'fi-img',  'fn-img',  'img-prev', null);

  // Keyboard shortcut: Enter in text area = encrypt
  document.getElementById('enc-text-input')?.addEventListener('keydown', e => {
    if (e.ctrlKey && e.key === 'Enter') encryptText();
  });

  // Auto-generate key placeholder hint
  ['enc-text-key','enc-file-key','enc-img-key','dec-key'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.placeholder = 'Masukkan hex key atau klik ⚙ Generate';
  });

  console.log('%cCipherForge v1.0 ready', 'color:#00ff88;font-family:monospace;font-size:14px');
});
