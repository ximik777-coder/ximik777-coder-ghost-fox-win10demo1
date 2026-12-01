/* Ghost Fox // Matrix control panel */
(() => {
  'use strict';

  const params = new URLSearchParams(location.search);
  const API = 'http://127.0.0.1:' + (params.get('api_port') || '18080');

  const $status = document.getElementById('status');
  const $log = document.getElementById('log');
  const $logo = document.getElementById('logo');
  const $vless = document.getElementById('vless');

  /* ---------- canvas rain ---------- */
  const canvas = document.getElementById('matrix');
  const ctx = canvas.getContext('2d');
  const glyphs = 'アイウエオカキクケコサシスセソ0123456789ABCDEF$#@%&';
  let drops = [];

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const cols = Math.floor(canvas.width / 16);
    drops = new Array(cols).fill(0).map(() => Math.random() * canvas.height / 16);
  }
  window.addEventListener('resize', resize);
  resize();

  function draw() {
    ctx.fillStyle = 'rgba(0, 0, 0, 0.08)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.font = '15px Consolas, monospace';
    for (let i = 0; i < drops.length; i++) {
      const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
      const x = i * 16;
      const y = drops[i] * 16;
      ctx.fillStyle = Math.random() > 0.975 ? '#c8ffd8' : '#00ff66';
      ctx.fillText(ch, x, y);
      if (y > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i] += 0.9;
    }
    if (!document.getElementById('matrix')) return;
    requestAnimationFrame(draw);
  }
  requestAnimationFrame(draw);

  /* ---------- API ---------- */
  async function api(path, options) {
    const r = await fetch(API + path, options);
    return await r.json();
  }

  function renderStatus(s) {
    let line;
    if (s && s.ok) {
      line = 'MODE: [ ' + s.mode + ' ]  SOCKS5: 127.0.0.1:' + s.socks_port +
             '  BACKEND: ' + (s.backend_port ? s.backend_port : '-') +
             '  TUNNEL: ' + (s.tunnel ? 'UP' : 'DOWN') +
             '  KEY: ' + (s.has_key ? 'LOADED' : 'EMPTY');
    } else if (s && s.error) {
      line = '<span class="err">ERROR: ' + escapeHtml(s.error) + '</span>';
    } else {
      line = '<span class="err">API OFFLINE</span>';
    }
    $status.innerHTML = line;
    document.querySelectorAll('.mode-btn').forEach(b => {
      b.classList.toggle('active', !!(s && s.ok && b.dataset.mode === s.mode));
    });
  }

  function escapeHtml(t) {
    return String(t).replace(/[&<>"']/g,
      c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function say(msg, bad) {
    $log.textContent = msg;
    $log.classList.toggle('bad', !!bad);
  }

  async function poll() {
    try {
      renderStatus(await api('/status'));
    } catch (e) {
      renderStatus(null);
    }
  }

  async function setMode(mode) {
    say('switching to ' + mode + '...');
    try {
      const s = await api('/mode?set=' + mode, { method: 'POST' });
      renderStatus(s);
      say(s.ok ? ('mode = ' + s.mode + ', socks5 :' + s.socks_port) : ('failed: ' + s.error), !s.ok);
    } catch (e) {
      say('API request failed', true);
    }
    setTimeout(poll, 300);
  }

  document.querySelectorAll('.mode-btn').forEach(b => {
    b.addEventListener('click', () => setMode(b.dataset.mode));
  });

  document.getElementById('apply').addEventListener('click', async () => {
    const key = $vless.value.trim();
    if (!key.startsWith('vless://')) {
      say('not a vless:// key', true);
      return;
    }
    try {
      const s = await api('/config', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: key
      });
      say(s.ok ? 'key imported, configs generated' : ('failed: ' + s.error), !s.ok);
      if (s.ok) $vless.value = '';
    } catch (e) {
      say('API request failed', true);
    }
    setTimeout(poll, 300);
  });

  document.getElementById('wipe').addEventListener('click', async () => {
    try {
      await api('/config', { method: 'DELETE' });
      say('stored key wiped');
    } catch (e) {
      say('API request failed', true);
    }
    setTimeout(poll, 300);
  });

  /* ---------- panic mode: triple click on the logo ---------- */
  let clicks = 0, lastClick = 0;
  $logo.addEventListener('click', async () => {
    const now = Date.now();
    clicks = (now - lastClick < 900) ? clicks + 1 : 1;
    lastClick = now;
    if (clicks < 3) return;
    clicks = 0;
    try { localStorage.clear(); sessionStorage.clear(); } catch (e) {}
    try { await api('/config', { method: 'DELETE' }); } catch (e) {}
    document.title = '404 Not Found';
    document.documentElement.innerHTML =
      '<head><title>404 Not Found</title></head>' +
      '<body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body>';
  });

  poll();
  setInterval(poll, 2500);
})();
