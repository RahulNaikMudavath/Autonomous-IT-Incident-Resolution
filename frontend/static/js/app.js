// Shared AegisOps Console Interactions (Sidebar, Cmd+K Search, Notifications, Toasts, Badges)

window.AegisUI = (() => {
  function showToast(message, tone = 'primary') {
    let container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      container.className = 'fixed bottom-6 right-6 z-50 flex flex-col gap-2 max-w-sm';
      document.body.appendChild(container);
    }

    const toneClasses = {
      primary: 'bg-surface border-primary/50 text-on-surface',
      warning: 'bg-surface border-warning/50 text-on-surface',
      critical: 'bg-surface border-critical/50 text-on-surface',
    };
    const dotClasses = {
      primary: 'bg-primary',
      warning: 'bg-warning',
      critical: 'bg-critical',
    };

    const toast = document.createElement('div');
    toast.className = `px-4 py-3 rounded-md border flex items-center gap-3 text-body-sm font-body transition-all duration-surface-enter ${toneClasses[tone] || toneClasses.primary}`;
    toast.innerHTML = `<span class="w-2 h-2 rounded-full shrink-0 ${dotClasses[tone] || dotClasses.primary}"></span><span class="flex-1">${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 180);
    }, 3400);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  async function refreshSidebarCounts() {
    try {
      const res = await fetch('/api/dashboard');
      if (!res.ok) return;
      const data = await res.json();
      const c = data.counts;
      const incEl = document.getElementById('nav-incidents-count');
      const aprEl = document.getElementById('nav-approvals-count');
      if (incEl && c) incEl.textContent = c.open_incidents;
      if (aprEl && c) aprEl.textContent = c.pending_approvals;
    } catch (_) {}
  }

  function initShell() {
    // Mobile sidebar toggle
    const menuBtn = document.getElementById('mobile-menu-btn');
    const sidebar = document.getElementById('sidebar');
    if (menuBtn && sidebar) {
      menuBtn.addEventListener('click', () => {
        sidebar.classList.toggle('hidden');
        sidebar.classList.toggle('fixed');
        sidebar.classList.toggle('inset-y-0');
        sidebar.classList.toggle('left-0');
        sidebar.classList.toggle('z-40');
      });
    }

    // Notifications popover
    const notifBtn = document.getElementById('notifications-btn');
    const notifPanel = document.getElementById('notifications-panel');
    if (notifBtn && notifPanel) {
      notifBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        notifPanel.classList.toggle('hidden');
      });
      document.addEventListener('click', (e) => {
        if (!notifPanel.contains(e.target) && !notifBtn.contains(e.target)) {
          notifPanel.classList.add('hidden');
        }
      });
    }

    // Global Search & Cmd+K modal
    const searchInput = document.getElementById('global-search-input');
    const searchModal = document.getElementById('search-modal');
    const modalInput = document.getElementById('search-modal-input');
    const modalResults = document.getElementById('search-modal-results');
    const closeSearchBtn = document.getElementById('close-search-modal');

    function openSearch(prefill = '') {
      if (!searchModal) return;
      searchModal.classList.remove('hidden');
      if (modalInput) {
        modalInput.value = prefill;
        modalInput.focus();
        runSearch(prefill);
      }
    }

    function closeSearch() {
      if (searchModal) searchModal.classList.add('hidden');
    }

    async function runSearch(q) {
      if (!modalResults) return;
      try {
        const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
        const data = await res.json();
        const sections = [];

        if (data.incidents?.length) {
          sections.push(`<div class="text-label-sm font-label uppercase text-on-surface-muted px-2 py-1">Incidents</div>`);
          data.incidents.forEach((i) => {
            sections.push(`<a href="/incidents/${encodeURIComponent(i.id)}" class="flex items-center justify-between px-3 py-2 rounded hover:bg-surface-elevated text-body-sm">
              <span class="flex items-center gap-2"><span class="font-mono text-mono-sm text-primary">${escapeHtml(i.id)}</span><span class="text-on-surface">${escapeHtml(i.title)}</span></span>
              <span class="font-label text-label-sm text-on-surface-muted">${escapeHtml(i.status)}</span>
            </a>`);
          });
        }
        if (data.kb?.length) {
          sections.push(`<div class="text-label-sm font-label uppercase text-on-surface-muted px-2 py-1 mt-2">Knowledge Base</div>`);
          data.kb.forEach((k) => {
            sections.push(`<a href="/knowledge-base?q=${encodeURIComponent(k.doc_id)}" class="flex items-center justify-between px-3 py-2 rounded hover:bg-surface-elevated text-body-sm">
              <span class="flex items-center gap-2"><span class="font-mono text-mono-sm text-warning">${escapeHtml(k.doc_id)}</span><span class="text-on-surface">${escapeHtml(k.title)}</span></span>
              <span class="font-label text-label-sm text-on-surface-muted">${escapeHtml(k.category)}</span>
            </a>`);
          });
        }
        if (data.audit?.length) {
          sections.push(`<div class="text-label-sm font-label uppercase text-on-surface-muted px-2 py-1 mt-2">Audit Trail</div>`);
          data.audit.forEach((a) => {
            sections.push(`<a href="/audit-trail" class="flex items-center justify-between px-3 py-2 rounded hover:bg-surface-elevated text-body-sm">
              <span class="flex items-center gap-2"><span class="font-mono text-mono-sm text-primary">${escapeHtml(a.incident_id)}</span><span class="text-on-surface">${escapeHtml(a.details)}</span></span>
              <span class="font-mono text-mono-sm text-on-surface-muted">${escapeHtml(a.timestamp_utc)}</span>
            </a>`);
          });
        }
        modalResults.innerHTML = sections.length
          ? sections.join('')
          : `<div class="p-4 text-center font-body text-body-sm text-on-surface-muted">No matching incidents, runbooks, or audit logs.</div>`;
      } catch (_) {}
    }

    if (searchInput) {
      searchInput.addEventListener('focus', () => openSearch(searchInput.value));
    }
    if (modalInput) {
      let timer;
      modalInput.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(() => runSearch(modalInput.value), 160);
      });
    }
    if (closeSearchBtn) closeSearchBtn.addEventListener('click', closeSearch);
    if (searchModal) {
      searchModal.addEventListener('click', (e) => {
        if (e.target === searchModal) closeSearch();
      });
    }
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openSearch();
      } else if (e.key === 'Escape') {
        closeSearch();
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (window.lucide) window.lucide.createIcons();
    initShell();
  });

  return { showToast, escapeHtml, refreshSidebarCounts };
})();
