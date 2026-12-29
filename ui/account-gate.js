/* lw-account: drop-in Shadow DOM 30-day free-account gate + Settings row */
(function () {
  "use strict";

  if (window.LwAccountGate && window.LwAccountGate.__initialized) return;

  const THEMES = {
    dark: {
      bg: "#16181d",
      surface: "#1f232b",
      text: "#f1f5f9",
      muted: "#94a3b8",
      border: "rgba(255,255,255,0.12)",
      backdrop: "rgba(7,9,13,0.78)",
      btnText: "#ffffff",
      errorBg: "rgba(239,68,68,0.14)",
      errorText: "#fca5a5",
      pillBg: "rgba(255,255,255,0.06)",
    },
    soft: {
      bg: "#242730",
      surface: "#2d313d",
      text: "#eceff4",
      muted: "#aeb6c5",
      border: "rgba(255,255,255,0.14)",
      backdrop: "rgba(18,20,26,0.74)",
      btnText: "#ffffff",
      errorBg: "rgba(248,113,113,0.16)",
      errorText: "#fecaca",
      pillBg: "rgba(255,255,255,0.07)",
    },
    oled: {
      bg: "#000000",
      surface: "#0d0f12",
      text: "#f8fafc",
      muted: "#9ca3af",
      border: "rgba(255,255,255,0.18)",
      backdrop: "rgba(0,0,0,0.88)",
      btnText: "#ffffff",
      errorBg: "rgba(239,68,68,0.18)",
      errorText: "#fca5a5",
      pillBg: "rgba(255,255,255,0.08)",
    },
    light: {
      bg: "#ffffff",
      surface: "#f8fafc",
      text: "#0f172a",
      muted: "#475569",
      border: "rgba(15,23,42,0.14)",
      backdrop: "rgba(15,23,42,0.52)",
      btnText: "#ffffff",
      errorBg: "rgba(220,38,38,0.08)",
      errorText: "#b91c1c",
      pillBg: "rgba(15,23,42,0.05)",
    },
  };

  function detectTheme() {
    const raw =
      (document.documentElement && document.documentElement.getAttribute("data-theme")) ||
      (document.body && document.body.getAttribute("data-theme")) ||
      "";
    const t = String(raw).toLowerCase().trim();
    if (t === "oled" || t === "amoled") return "oled";
    if (t === "soft" || t === "slate" || t === "dim") return "soft";
    if (t === "light") return "light";
    if (t === "dark") return "dark";
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      return "light";
    }
    return "dark";
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  const state = {
    cfg: {
      apiBase: "/api/account",
      getHeaders: null,
      openUrl: null,
      onOpenLicense: null,
      onStatusChange: null,
      settingsContainer: null,
    },
    status: null,
    host: null,
    shadow: null,
    pollTimer: null,
    pollFailures: 0,
    settingsEl: null,
    lastAuthUrl: null,
    themeObserver: null,
    fadingOut: false,
    modalVisible: false,
    suspended: false,
    lastRenderKey: "",
    lastPending: false,
    previousActive: null,
  };

  function headers(extra) {
    const base = Object.assign({}, extra || {});
    if (typeof state.cfg.getHeaders === "function") {
      try {
        const h = state.cfg.getHeaders();
        if (h && typeof h === "object") Object.assign(base, h);
      } catch (_) {}
    }
    return base;
  }

  async function apiFetch(path, opts) {
    const url = state.cfg.apiBase.replace(/\/+$/, "") + path;
    const res = await fetch(
      url,
      Object.assign({ credentials: "same-origin" }, opts, { headers: headers(opts && opts.headers) })
    );
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch (_) {}
    if (!res.ok) {
      throw new Error((json && json.error) || "Request failed (" + res.status + ")");
    }
    return json;
  }

  function setStatus(s) {
    const prevBlocked = state.status ? Boolean(state.status.blocked) : false;
    state.status = s;
    if (!s || !s.blocked) {
      state.suspended = false;
    }
    if (typeof state.cfg.onStatusChange === "function") {
      try {
        state.cfg.onStatusChange(s);
      } catch (_) {}
    }
    renderModal(prevBlocked);
    if (state.settingsEl) renderSettingsRow(state.settingsEl);

    if (s && s.login_pending) {
      startPolling();
    } else {
      stopPolling();
    }
  }

  function startPolling() {
    if (state.pollTimer) return;
    state.pollFailures = 0;
    state.pollTimer = setInterval(async () => {
      try {
        const s = await apiFetch("/poll", { method: "GET" });
        state.pollFailures = 0;
        if (s) setStatus(s);
      } catch (_) {
        state.pollFailures += 1;
        if (state.pollFailures >= 5 && state.status) {
          setStatus(
            Object.assign({}, state.status, {
              login_error: "Lost connection to the app while waiting for sign-in. Please retry.",
            })
          );
        }
      }
    }, 1000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    state.pollFailures = 0;
  }

  async function refresh() {
    try {
      const s = await apiFetch("/status", { method: "GET" });
      if (s) setStatus(s);
      return s;
    } catch (_) {
      return null;
    }
  }

  async function startLogin() {
    try {
      const res = await apiFetch("/start", { method: "POST" });
      if (res && res.auth_url) {
        state.lastAuthUrl = res.auth_url;
        if (res.browser_opened === false) {
          if (typeof state.cfg.openUrl === "function") {
            try {
              state.cfg.openUrl(res.auth_url);
            } catch (_) {}
          } else {
            try {
              window.open(res.auth_url, "_blank", "noopener");
            } catch (_) {}
          }
        }
      }
      await refresh();
    } catch (err) {
      const msg = (err && err.message) || String(err);
      const base = state.status || {
        state: "account_required",
        blocked: true,
        days_used: 30,
        days_remaining: 0,
        grace_days: 30,
        display_name: "this app",
      };
      setStatus(Object.assign({}, base, { login_error: msg, login_pending: false }));
    }
  }

  async function cancelLogin() {
    stopPolling();
    try {
      await apiFetch("/cancel", { method: "POST" });
    } catch (_) {}
    await refresh();
  }

  async function signOut() {
    try {
      const s = await apiFetch("/signout", { method: "POST" });
      if (s) setStatus(s);
      else await refresh();
    } catch (_) {}
  }

  function suspendForLicense(active) {
    state.suspended = Boolean(active);
    state.lastRenderKey = "";
    renderModal(true);
  }

  function ensureHost() {
    if (state.host && state.shadow) return;
    const host = document.createElement("div");
    host.id = "lw-account-gate-host";
    host.style.position = "fixed";
    host.style.inset = "0";
    host.style.zIndex = "2147483600";
    host.style.pointerEvents = "none";
    const shadow = host.attachShadow({ mode: "open" });
    document.body.appendChild(host);
    state.host = host;
    state.shadow = shadow;
  }

  function getFocusable(root) {
    return Array.from(
      root.querySelectorAll('button, a[href], [tabindex]:not([tabindex="-1"])')
    ).filter((el) => !el.disabled && el.offsetParent !== null);
  }

  function onKeyDown(e) {
    if (!state.modalVisible || state.suspended || !state.shadow) return;
    if (e.key === "Escape" && state.status && state.status.blocked) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (e.key === "Tab") {
      const focusables = getFocusable(state.shadow);
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const active = state.shadow.activeElement;
      const idx = focusables.indexOf(active);
      if (e.shiftKey) {
        if (idx <= 0) {
          e.preventDefault();
          focusables[focusables.length - 1].focus();
        }
      } else {
        if (idx === -1 || idx >= focusables.length - 1) {
          e.preventDefault();
          focusables[0].focus();
        }
      }
    }
  }

  function renderModal(prevBlocked) {
    const s = state.status;
    if (!s) return;

    const shouldShow = Boolean(s.blocked);
    if (!shouldShow) {
      state.lastRenderKey = "";
      state.lastPending = false;
      if (state.modalVisible && state.host && !state.fadingOut) {
        state.fadingOut = true;
        const overlay = state.shadow && state.shadow.querySelector(".lw-overlay");
        if (overlay) {
          overlay.classList.add("lw-fade-out");
        }
        setTimeout(() => {
          state.modalVisible = false;
          state.fadingOut = false;
          if (state.host) state.host.style.pointerEvents = "none";
          if (state.shadow) state.shadow.innerHTML = "";
          document.removeEventListener("keydown", onKeyDown, true);
          if (state.previousActive && typeof state.previousActive.focus === "function") {
            try { state.previousActive.focus(); } catch (_) {}
          }
          state.previousActive = null;
        }, overlay ? 220 : 0);
      }
      return;
    }

    const themeName = detectTheme();
    const t = THEMES[themeName] || THEMES.dark;
    const accent =
      themeName === "light"
        ? s.accent_hex || "#2563eb"
        : s.accent_dark_hex || s.accent_hex || "#3b82f6";
    const renderKey = [
      shouldShow ? "1" : "0",
      state.suspended ? "1" : "0",
      s.login_pending ? "1" : "0",
      s.login_error || "",
      themeName,
      s.display_name || "",
      accent,
      s.supports_license_key ? "1" : "0",
    ].join("|");

    if (state.modalVisible && renderKey === state.lastRenderKey) {
      return;
    }

    ensureHost();
    if (!state.modalVisible) {
      state.previousActive = document.activeElement;
      state.modalVisible = true;
      state.fadingOut = false;
      document.addEventListener("keydown", onKeyDown, true);
    }

    const pendingToggled = state.lastPending !== Boolean(s.login_pending);
    state.lastRenderKey = renderKey;
    state.lastPending = Boolean(s.login_pending);

    const appName = escapeHtml(s.display_name || "this app");

    // Non-blocking slim top banner while the user enters a license key in the host app's modal.
    if (state.suspended) {
      state.host.style.pointerEvents = "none";
      state.shadow.innerHTML = `
        <style>
          :host { all: initial; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
          .lw-banner {
            position: fixed;
            top: 12px;
            left: 50%;
            transform: translateX(-50%);
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 8px 14px;
            border-radius: 999px;
            background: ${t.bg};
            color: ${t.text};
            border: 1px solid ${t.border};
            box-shadow: 0 12px 32px rgba(0,0,0,0.35);
            font-size: 13px;
            pointer-events: auto;
          }
          .lw-banner button {
            appearance: none;
            border: 0;
            border-radius: 999px;
            padding: 5px 12px;
            background: ${accent};
            color: ${t.btnText};
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
          }
          .lw-banner button:hover { filter: brightness(1.08); }
        </style>
        <div class="lw-banner" role="status">
          <span>Entering license key…</span>
          <button type="button" class="lw-resume-btn">Back to Free Account Sign-In</button>
        </div>
      `;
      const resumeBtn = state.shadow.querySelector(".lw-resume-btn");
      if (resumeBtn) resumeBtn.addEventListener("click", () => suspendForLicense(false));
      return;
    }

    state.host.style.pointerEvents = "auto";

    const errorHtml = s.login_error
      ? `<div class="lw-error" role="alert">${escapeHtml(s.login_error)}</div>`
      : "";

    const licenseHtml =
      s.supports_license_key && typeof state.cfg.onOpenLicense === "function"
        ? `<button type="button" class="lw-link lw-license-btn">Already have a license key?</button>`
        : "";

    const bodyControls = s.login_pending
      ? `
        <div class="lw-pending">
          <div class="lw-spinner" aria-hidden="true"></div>
          <div class="lw-pending-text">Finish signing in in your browser…</div>
        </div>
        <div class="lw-actions">
          <button type="button" class="lw-btn-secondary lw-reopen-btn">Re-open sign-in page</button>
          <button type="button" class="lw-link lw-cancel-btn">Cancel</button>
        </div>
      `
      : `
        <div class="lw-actions">
          <button type="button" class="lw-btn-primary lw-start-btn">Get Free Account / Sign In</button>
          ${licenseHtml}
        </div>
      `;

    state.shadow.innerHTML = `
      <style>
        :host { all: initial; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
        .lw-overlay {
          position: fixed;
          inset: 0;
          background: ${t.backdrop};
          backdrop-filter: blur(8px);
          -webkit-backdrop-filter: blur(8px);
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
          opacity: 1;
          transition: opacity 200ms ease;
        }
        .lw-overlay.lw-fade-out { opacity: 0; pointer-events: none; }
        .lw-card {
          width: 100%;
          max-width: 440px;
          background: ${t.bg};
          color: ${t.text};
          border: 1px solid ${t.border};
          border-radius: 16px;
          padding: 28px 28px 24px;
          box-shadow: 0 24px 60px rgba(0,0,0,0.45);
          box-sizing: border-box;
        }
        .lw-badge {
          display: inline-block;
          font-size: 11px;
          font-weight: 600;
          letter-spacing: 0.04em;
          text-transform: uppercase;
          color: ${t.muted};
          background: ${t.pillBg};
          border: 1px solid ${t.border};
          padding: 4px 10px;
          border-radius: 999px;
          margin-bottom: 14px;
        }
        h2 {
          margin: 0 0 10px;
          font-size: 21px;
          font-weight: 700;
          line-height: 1.25;
          letter-spacing: -0.01em;
        }
        p {
          margin: 0 0 10px;
          font-size: 14px;
          line-height: 1.55;
          color: ${t.text};
        }
        .lw-sub {
          margin: 0 0 20px;
          font-size: 13px;
          line-height: 1.5;
          color: ${t.muted};
        }
        .lw-error {
          margin: 0 0 16px;
          padding: 10px 12px;
          border-radius: 10px;
          background: ${t.errorBg};
          color: ${t.errorText};
          font-size: 13px;
          line-height: 1.4;
        }
        .lw-actions {
          display: flex;
          flex-direction: column;
          gap: 10px;
          align-items: stretch;
        }
        .lw-btn-primary {
          appearance: none;
          border: 0;
          border-radius: 10px;
          padding: 12px 16px;
          background: ${accent};
          color: ${t.btnText};
          font-size: 14px;
          font-weight: 600;
          cursor: pointer;
          transition: filter 120ms ease, transform 80ms ease;
        }
        .lw-btn-primary:hover { filter: brightness(1.08); }
        .lw-btn-primary:active { transform: translateY(1px); }
        .lw-btn-primary:focus-visible, .lw-btn-secondary:focus-visible, .lw-link:focus-visible {
          outline: 2px solid ${accent};
          outline-offset: 2px;
        }
        .lw-btn-secondary {
          appearance: none;
          border: 1px solid ${t.border};
          border-radius: 10px;
          padding: 10px 14px;
          background: ${t.surface};
          color: ${t.text};
          font-size: 13px;
          font-weight: 600;
          cursor: pointer;
        }
        .lw-btn-secondary:hover { filter: brightness(1.06); }
        .lw-link {
          appearance: none;
          border: 0;
          background: transparent;
          color: ${t.muted};
          font-size: 13px;
          padding: 6px;
          cursor: pointer;
          text-decoration: underline;
          text-underline-offset: 3px;
        }
        .lw-link:hover { color: ${t.text}; }
        .lw-pending {
          display: flex;
          align-items: center;
          gap: 12px;
          padding: 12px 14px;
          margin-bottom: 14px;
          border-radius: 10px;
          background: ${t.surface};
          border: 1px solid ${t.border};
        }
        .lw-pending-text { font-size: 13px; font-weight: 500; }
        .lw-spinner {
          width: 18px;
          height: 18px;
          border-radius: 50%;
          border: 2px solid ${t.border};
          border-top-color: ${accent};
          animation: lw-spin 0.8s linear infinite;
          flex: none;
        }
        @keyframes lw-spin { to { transform: rotate(360deg); } }
      </style>
      <div class="lw-overlay" role="dialog" aria-modal="true" aria-labelledby="lw-gate-title">
        <div class="lw-card">
          <div class="lw-badge">100% Free Account</div>
          <h2 id="lw-gate-title">Thanks for using ${appName}</h2>
          <p>We appreciate you using ${appName}. To continue using it, please sign up for a 100% free account, no strings attached.</p>
          <p class="lw-sub">Personal emails welcome. No credit card, ever. One free account unlocks all That One apps.</p>
          ${errorHtml}
          ${bodyControls}
        </div>
      </div>
    `;

    const startBtn = state.shadow.querySelector(".lw-start-btn");
    if (startBtn) startBtn.addEventListener("click", startLogin);
    const reopenBtn = state.shadow.querySelector(".lw-reopen-btn");
    if (reopenBtn) reopenBtn.addEventListener("click", startLogin);
    const cancelBtn = state.shadow.querySelector(".lw-cancel-btn");
    if (cancelBtn) cancelBtn.addEventListener("click", cancelLogin);
    const licBtn = state.shadow.querySelector(".lw-license-btn");
    if (licBtn) {
      licBtn.addEventListener("click", () => {
        suspendForLicense(true);
        if (typeof state.cfg.onOpenLicense === "function") state.cfg.onOpenLicense();
      });
    }

    if (!prevBlocked || pendingToggled) {
      const first = getFocusable(state.shadow)[0];
      if (first) first.focus();
    }
  }

  function renderSettingsRow(el) {
    if (!el) return;
    state.settingsEl = el;
    const s = state.status;
    if (!s) {
      el.textContent = "";
      return;
    }

    if (!el.shadowRoot) {
      el.attachShadow({ mode: "open" });
    }
    const themeName = detectTheme();
    const t = THEMES[themeName] || THEMES.dark;
    const accent =
      themeName === "light"
        ? s.accent_hex || "#2563eb"
        : s.accent_dark_hex || s.accent_hex || "#3b82f6";

    let label = "";
    let actionHtml = "";
    const deleteUrl =
      s.delete_account_url || "https://myaccount.connections.icu/data-privacy#delete-account";
    if (s.state === "paid_bypass") {
      label = "Commercial / Plus license active";
    } else if (s.state === "signed_in" && s.account) {
      const who = s.account.display_name || s.account.email || "Connections account";
      label = "Signed in as " + who;
      actionHtml =
        `<a class="lw-row-link" href="${escapeHtml(deleteUrl)}" target="_blank" rel="noopener noreferrer">Delete account</a>` +
        `<button type="button" class="lw-row-btn lw-row-signout">Sign out</button>`;
    } else if (s.login_pending) {
      label = "Finish signing in in your browser…";
      actionHtml = `<button type="button" class="lw-row-btn lw-row-cancel">Cancel</button>`;
    } else if (s.state === "signed_out" || s.enforce_gate === false) {
      label = "Optional free Connections account";
      actionHtml = `<button type="button" class="lw-row-btn lw-row-signin">Sign in (Free)</button>`;
    } else {
      const days = typeof s.days_remaining === "number" ? s.days_remaining : 0;
      label =
        days > 0
          ? "Free to use. In " + days + " day" + (days === 1 ? "" : "s") + " it asks for a free account"
          : "Free account required";
      actionHtml = `<button type="button" class="lw-row-btn lw-row-signin">Sign in (Free)</button>`;
    }

    el.shadowRoot.innerHTML = `
      <style>
        :host { display: block; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
        .lw-row {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 12px;
          padding: 10px 12px;
          border-radius: 10px;
          background: ${t.pillBg};
          border: 1px solid ${t.border};
          color: ${t.text};
          font-size: 13px;
        }
        .lw-row-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .lw-row-btn {
          appearance: none;
          border: 1px solid ${t.border};
          border-radius: 8px;
          padding: 5px 10px;
          font-size: 12px;
          font-weight: 600;
          background: ${t.surface};
          color: ${t.text};
          cursor: pointer;
          flex: none;
        }
        .lw-row-signin {
          background: ${accent};
          border-color: transparent;
          color: #ffffff;
        }
        .lw-row-btn:hover { filter: brightness(1.08); }
        .lw-row-link {
          color: ${t.muted};
          font-size: 12px;
          text-decoration: underline;
          text-underline-offset: 2px;
          flex: none;
        }
        .lw-row-link:hover { color: ${t.text}; }
      </style>
      <div class="lw-row">
        <span class="lw-row-label">${escapeHtml(label)}</span>
        ${actionHtml}
      </div>
    `;

    const signInBtn = el.shadowRoot.querySelector(".lw-row-signin");
    if (signInBtn) signInBtn.addEventListener("click", startLogin);
    const signOutBtn = el.shadowRoot.querySelector(".lw-row-signout");
    if (signOutBtn) signOutBtn.addEventListener("click", signOut);
    const cancelBtn = el.shadowRoot.querySelector(".lw-row-cancel");
    if (cancelBtn) cancelBtn.addEventListener("click", cancelLogin);
  }

  function renderAboutSection(el, opts) {
    if (!el) return;
    if (!el.shadowRoot) {
      el.attachShadow({ mode: "open" });
    }
    const statusAbout = state.status && state.status.about ? state.status.about : {};
    const o = Object.assign({}, statusAbout, opts || {});
    const themeName = detectTheme();
    const t = THEMES[themeName] || THEMES.dark;
    const appName = escapeHtml(o.app_name || (state.status && state.status.display_name) || "App");
    const version = o.version ? "v" + escapeHtml(String(o.version).replace(/^v/i, "")) : "";
    const companyName = escapeHtml(o.company_name || "LunarWerx LLC");
    const companyUrl = escapeHtml(o.company_url || "https://lunarwerx.com");
    const githubUrl = escapeHtml(o.github_url || "https://github.com/LunarWerxs");
    const privacyUrl = escapeHtml(o.privacy_url || "https://lunarwerx.com/privacy");
    const termsUrl = escapeHtml(o.terms_url || "https://lunarwerx.com/terms");
    const discordUrl = escapeHtml(o.discord_url || "https://lunarwerx.com/discord");
    const year = new Date().getFullYear();

    el.shadowRoot.innerHTML = `
      <style>
        :host { display: block; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
        .lw-about {
          display: flex;
          flex-direction: column;
          gap: 8px;
          padding: 12px 14px;
          border-radius: 10px;
          background: ${t.pillBg};
          border: 1px solid ${t.border};
          color: ${t.text};
          font-size: 13px;
        }
        .lw-about-head {
          display: flex;
          align-items: baseline;
          justify-content: space-between;
          gap: 8px;
        }
        .lw-about-name { font-weight: 600; }
        .lw-about-ver { color: ${t.muted}; font-size: 12px; }
        .lw-about-links {
          display: flex;
          flex-wrap: wrap;
          gap: 6px 12px;
          font-size: 12px;
          color: ${t.muted};
        }
        .lw-about-links a {
          color: ${t.text};
          text-decoration: none;
          border-bottom: 1px solid transparent;
        }
        .lw-about-links a:hover { border-bottom-color: currentColor; }
      </style>
      <div class="lw-about" data-slot="lw-about">
        <div class="lw-about-head">
          <span class="lw-about-name">${appName}</span>
          ${version ? `<span class="lw-about-ver">${version}</span>` : ""}
        </div>
        <div class="lw-about-links">
          <span>&copy; ${year} <a href="${companyUrl}" target="_blank" rel="noopener noreferrer">${companyName}</a></span>
          <a href="${githubUrl}" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a href="${discordUrl}" target="_blank" rel="noopener noreferrer">Discord</a>
          <a href="${privacyUrl}" target="_blank" rel="noopener noreferrer">Privacy</a>
          <a href="${termsUrl}" target="_blank" rel="noopener noreferrer">Terms</a>
        </div>
      </div>
    `;
  }

  function observeTheme() {
    if (state.themeObserver || typeof MutationObserver === "undefined") return;
    state.themeObserver = new MutationObserver(() => {
      if (state.modalVisible) renderModal(true);
      if (state.settingsEl) renderSettingsRow(state.settingsEl);
    });
    if (document.documentElement) {
      state.themeObserver.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
    }
    if (document.body) {
      state.themeObserver.observe(document.body, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
    }
  }

  function init(opts) {
    if (opts && typeof opts === "object") {
      if (opts.apiBase) state.cfg.apiBase = String(opts.apiBase);
      if (typeof opts.getHeaders === "function") state.cfg.getHeaders = opts.getHeaders;
      if (typeof opts.openUrl === "function") state.cfg.openUrl = opts.openUrl;
      if (typeof opts.onOpenLicense === "function") state.cfg.onOpenLicense = opts.onOpenLicense;
      if (typeof opts.onStatusChange === "function") state.cfg.onStatusChange = opts.onStatusChange;
      if (opts.settingsContainer) state.settingsEl = opts.settingsContainer;
    }
    observeTheme();
    return refresh();
  }

  window.LwAccountGate = {
    __initialized: true,
    init,
    refresh,
    renderSettingsRow,
    renderAboutSection,
    suspendForLicense,
    startLogin,
    cancelLogin,
    signOut,
  };
})();
