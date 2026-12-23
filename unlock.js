'use strict';

(() => {
  const get = (id) => document.getElementById(id);
  const secret = get('secret');
  const status = get('status');
  const unlock = get('unlock');
  const reveal = get('show');
  const idleLimit = 15 * 60 * 1000;
  const settingsPrefix = 'interview-study:';
  const settingKeys = new Set(['notes-theme', 'notes-done']);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const fromBase64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  let frame = null;
  let blobUrl = null;
  let lastActivity = 0;
  let timer = null;
  let attempt = 0;

  function setPassphraseVisibility(visible) {
    secret.type = visible ? 'text' : 'password';
    reveal.textContent = visible ? 'Hide' : 'Show';
    reveal.setAttribute('aria-label', visible ? 'Hide passphrase' : 'Show passphrase');
  }

  function lock() {
    attempt += 1;
    clearInterval(timer);
    timer = null;
    frame?.remove();
    frame = null;
    if (blobUrl) URL.revokeObjectURL(blobUrl);
    blobUrl = null;
    get('reader').hidden = true;
    get('gate').hidden = false;
    secret.value = '';
    setPassphraseVisibility(false);
    unlock.disabled = false;
    status.textContent = '';
    secret.focus();
  }

  function checkIdle() {
    if (frame && Date.now() - lastActivity >= idleLimit) lock();
  }

  function loadSettings() {
    try {
      return Object.fromEntries([...settingKeys].map((key) => [key, localStorage.getItem(settingsPrefix + key)]));
    } catch {
      return {};
    }
  }

  function openReader(clear) {
    const settings = JSON.stringify(loadSettings()).replaceAll('<', '\\u003c');
    const settingsTag = `<script id="interview-reader-settings" type="application/json">${settings}</script>`;
    const html = decoder.decode(clear).replace('<!--interview-reader-settings-->', () => settingsTag);
    blobUrl = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    frame = document.createElement('iframe');
    frame.title = 'Interview Study Website';
    frame.setAttribute('sandbox', 'allow-scripts');
    frame.referrerPolicy = 'no-referrer';
    const fragment = /^#(?:search|fraud|alan)(?:\/[\w-]+)?$/.test(location.hash) ? location.hash : '';
    frame.src = blobUrl + fragment;
    get('frame-holder').replaceChildren(frame);
    get('gate').hidden = true;
    get('reader').hidden = false;
    lastActivity = Date.now();
    timer = setInterval(checkIdle, 5000);
  }

  get('lock').addEventListener('click', lock);
  reveal.addEventListener('click', () => setPassphraseVisibility(secret.type === 'password'));
  addEventListener('message', (event) => {
    if (!frame || event.source !== frame.contentWindow || event.origin !== 'null') return;
    if (event.data === 'reader-activity-v1') lastActivity = Date.now();
    const { type, key, value } = event.data ?? {};
    if (type !== 'interview-reader-setting' || !settingKeys.has(key) || typeof value !== 'string' || value.length > 20_000) return;
    try {
      localStorage.setItem(settingsPrefix + key, value);
    } catch {
      // Settings still work for the current open reader if storage is unavailable.
    }
  });
  document.addEventListener('visibilitychange', checkIdle);
  addEventListener('pageshow', checkIdle);
  addEventListener('pagehide', lock);

  get('unlock-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (unlock.disabled) return;
    if (!isSecureContext || !window.crypto?.subtle) {
      status.textContent = 'Open this site over HTTPS.';
      return;
    }

    const current = ++attempt;
    const passBytes = encoder.encode(secret.value);
    secret.value = '';
    setPassphraseVisibility(false);
    unlock.disabled = true;
    status.textContent = 'Unlocking on this device…';
    let clear;
    try {
      const response = await fetch('course.enc.json', { cache: 'no-store', credentials: 'omit', redirect: 'error' });
      if (!response.ok) throw new Error('Encrypted file missing');
      const payload = await response.json();
      if (payload.version !== 1 || payload.kdf !== 'PBKDF2-SHA256' || payload.cipher !== 'AES-256-GCM' || payload.iterations !== 600000 ||
          typeof payload.salt !== 'string' || typeof payload.iv !== 'string' || typeof payload.data !== 'string') {
        throw new Error('Invalid encrypted file');
      }
      const salt = fromBase64(payload.salt);
      const iv = fromBase64(payload.iv);
      const data = fromBase64(payload.data);
      if (salt.length !== 16 || iv.length !== 12 || data.length <= 16) throw new Error('Invalid encrypted file');

      const material = await crypto.subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
      passBytes.fill(0);
      const key = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: payload.iterations, hash: 'SHA-256' }, material,
        { name: 'AES-GCM', length: 256 }, false, ['decrypt'],
      );
      clear = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: encoder.encode('private-reading-room-v1'), tagLength: 128 }, key, data,
      ));
      if (attempt === current) {
        openReader(clear);
        status.textContent = '';
      }
    } catch {
      if (attempt === current) status.textContent = 'Could not unlock. Check your passphrase and try again.';
    } finally {
      passBytes.fill(0);
      clear?.fill(0);
      if (attempt === current) unlock.disabled = false;
    }
  });
})();
