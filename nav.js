// SHIELDED — shared nav injector
export function injectNav(activePath) {
  const navHTML = `
  <nav id="sidenav">
    <div class="logo">
      <svg viewBox="0 0 36 40" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M18 2L32 8V20C32 28.837 25.837 36.837 18 38C10.163 36.837 4 28.837 4 20V8L18 2Z" stroke="#F4B731" stroke-width="1.5" fill="rgba(244,183,49,0.06)"/>
        <path d="M12 20L16 24L24 16" stroke="#F4B731" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <div class="nav-items">
      <a href="/" ${activePath === '/' ? 'class="active"' : ''}>
        <span class="nav-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg></span>
        <span class="nav-label">Home</span>
      </a>
      <a href="/mint.html" ${activePath === '/mint.html' ? 'class="active"' : ''}>
        <span class="nav-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg></span>
        <span class="nav-label">Mint</span>
      </a>
      <a href="/gallery.html" ${activePath === '/gallery.html' ? 'class="active"' : ''}>
        <span class="nav-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg></span>
        <span class="nav-label">Gallery</span>
      </a>
      <a href="/marketplace.html" ${activePath === '/marketplace.html' ? 'class="active"' : ''}>
        <span class="nav-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2L3 6v14a2 2 0 002 2h14a2 2 0 002-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 01-8 0"/></svg></span>
        <span class="nav-label">Marketplace</span>
      </a>
      <a href="/my-collection.html" ${activePath === '/my-collection.html' ? 'class="active"' : ''}>
        <span class="nav-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span>
        <span class="nav-label">My Vault</span>
      </a>
    </div>
    <button class="toggle-btn" id="navToggle" aria-label="Toggle navigation">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
    </button>
  </nav>`;

  document.body.insertAdjacentHTML('afterbegin', `<div class="app">${navHTML}<main id="mainContent">`);
  document.body.insertAdjacentHTML('beforeend', '</main></div>');

  const nav = document.getElementById('sidenav');
  const mainEl = document.getElementById('mainContent');
  document.getElementById('navToggle').addEventListener('click', () => {
    nav.classList.toggle('open');
    mainEl.classList.toggle('nav-open');
  });
}

export function getCookie(name) {
  return document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith(`${name}=`))?.split('=')[1] || '';
}

export function apiFetch(url, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    headers['x-csrf-token'] = decodeURIComponent(getCookie('shielded_csrf'));
  }
  return fetch(url, { credentials: 'same-origin', ...options, headers });
}

export function esc(v) {
  return String(v ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
}

export function shortHash(v) {
  if (!v) return '—';
  if (v.length <= 16) return v;
  return `${v.slice(0,10)}…${v.slice(-8)}`;
}

export function formatDate(v) {
  if (!v) return '—';
  const d = new Date(v);
  if (isNaN(d)) return v;
  return d.toLocaleString();
}
