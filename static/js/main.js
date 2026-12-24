/* ============================================================================
   PHOTO GUARD AI — Shared Client Utilities
   CSRF helper, particle canvas, toast manager, sidebar toggle, live bell poll
   ============================================================================ */

(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  window.PG = window.PG || {};
  window.PG.csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  window.PG.fetch = function (url, options = {}) {
    const opts = Object.assign({}, options);
    opts.headers = Object.assign({}, opts.headers || {});
    if (window.PG.csrfToken && !opts.headers["X-CSRFToken"]) {
      opts.headers["X-CSRFToken"] = window.PG.csrfToken;
    }
    return fetch(url, opts);
  };

  // Toast Notification Utility
  window.PG.toast = function (message, category = "info", duration = 4500) {
    let stack = document.getElementById("pg-toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "pg-toast-stack";
      stack.className = "pg-toast-stack";
      document.body.appendChild(stack);
    }
    const icons = {
      success: "bi-check-circle-fill text-success",
      danger: "bi-exclamation-octagon-fill text-danger",
      warning: "bi-exclamation-triangle-fill text-warning",
      info: "bi-shield-check text-info",
    };
    const toast = document.createElement("div");
    toast.className = `pg-toast ${category}`;
    toast.innerHTML = `
      <i class="bi ${icons[category] || icons.info} fs-5 mt-1"></i>
      <div class="flex-grow-1 small">${escapeHtml(message)}</div>
      <button type="button" class="btn-close btn-sm" aria-label="Close"></button>
    `;
    toast.querySelector(".btn-close").addEventListener("click", () => toast.remove());
    stack.appendChild(toast);
    if (duration > 0) {
      setTimeout(() => {
        toast.style.transition = "opacity 0.25s ease, transform 0.25s ease";
        toast.style.opacity = "0";
        toast.style.transform = "translateX(20px)";
        setTimeout(() => toast.remove(), 260);
      }, duration);
    }
  };

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }
  window.PG.escapeHtml = escapeHtml;

  // Auto-dismiss server flash toasts
  document.querySelectorAll(".pg-toast[data-auto-dismiss='true']").forEach((el) => {
    const btn = el.querySelector(".btn-close");
    if (btn) btn.addEventListener("click", () => el.remove());
    setTimeout(() => {
      el.style.transition = "opacity 0.3s ease, transform 0.3s ease";
      el.style.opacity = "0";
      el.style.transform = "translateX(20px)";
      setTimeout(() => el.remove(), 320);
    }, 5200);
  });

  // Password visibility toggles
  document.querySelectorAll("[data-pw-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-pw-toggle"));
      if (!target) return;
      const icon = btn.querySelector("i");
      if (target.type === "password") {
        target.type = "text";
        if (icon) icon.className = "bi bi-eye-slash";
      } else {
        target.type = "password";
        if (icon) icon.className = "bi bi-eye";
      }
    });
  });

  // Mobile sidebar toggle
  const sidebar = document.getElementById("pg-sidebar");
  const backdrop = document.getElementById("pg-sidebar-backdrop");
  const toggleBtn = document.getElementById("pg-sidebar-toggle");
  const closeBtn = document.getElementById("pg-sidebar-close");

  function openSidebar() {
    if (sidebar) sidebar.classList.add("open");
    if (backdrop) backdrop.classList.add("show");
  }
  function closeSidebar() {
    if (sidebar) sidebar.classList.remove("open");
    if (backdrop) backdrop.classList.remove("show");
  }
  if (toggleBtn) toggleBtn.addEventListener("click", openSidebar);
  if (closeBtn) closeBtn.addEventListener("click", closeSidebar);
  if (backdrop) backdrop.addEventListener("click", closeSidebar);

  // Confirm delete helper on forms
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });

  // Scroll Reveal animations
  const reveals = document.querySelectorAll(".pg-reveal");
  if (reveals.length && "IntersectionObserver" in window) {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    reveals.forEach((el) => io.observe(el));
  } else {
    reveals.forEach((el) => el.classList.add("visible"));
  }

  // Subtle Neural Particle Canvas (Landing & Auth)
  const canvas = document.getElementById("pg-particle-canvas");
  if (canvas && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    let nodes = [];

    function resize() {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
      const count = Math.min(48, Math.max(20, Math.floor((width * height) / 36000)));
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.35,
        vy: (Math.random() - 0.5) * 0.35,
        r: Math.random() * 1.8 + 0.9,
      }));
    }

    function draw() {
      ctx.clearRect(0, 0, width, height);
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;

        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(0, 212, 255, 0.55)";
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 135) {
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = `rgba(96, 165, 250, ${(1 - dist / 135) * 0.16})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }
      requestAnimationFrame(draw);
    }

    resize();
    draw();
    window.addEventListener("resize", resize);
  }

  // Live notification badge polling (every 30s when authenticated)
  const bellBadge = document.getElementById("pg-topbar-bell-count");
  const sideBadge = document.getElementById("pg-sidebar-alert-count");
  const bellList = document.getElementById("pg-topbar-notif-list");

  function refreshNotifications() {
    if (!bellBadge && !sideBadge) return;
    fetch("/api/notifications/summary", { headers: { Accept: "application/json" } })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data) return;
        const count = Number(data.unread_count || 0);
        if (bellBadge) {
          bellBadge.textContent = count > 99 ? "99+" : String(count);
          bellBadge.style.display = count > 0 ? "inline-flex" : "none";
        }
        if (sideBadge) {
          sideBadge.textContent = count > 99 ? "99+" : String(count);
          sideBadge.style.display = count > 0 ? "inline-flex" : "none";
        }
        if (bellList && Array.isArray(data.items)) {
          if (!data.items.length) {
            bellList.innerHTML = `<div class="text-center py-3 small pg-muted">No alerts yet</div>`;
          } else {
            bellList.innerHTML = data.items
              .map(
                (it) => `
                  <a href="/alerts" class="dropdown-item py-2 border-bottom border-secondary border-opacity-10">
                    <div class="d-flex justify-content-between align-items-center gap-2">
                      <span class="small fw-semibold text-truncate ${it.is_read ? "pg-muted" : "text-white"}">${escapeHtml(it.title)}</span>
                      ${it.similarity_score != null ? `<span class="badge rounded-pill bg-primary bg-opacity-25 text-info">${Number(it.similarity_score).toFixed(0)}%</span>` : ""}
                    </div>
                    <div class="small pg-muted" style="font-size:0.72rem;">${escapeHtml(it.platform_name || "")} · ${escapeHtml(it.created_at || "")}</div>
                  </a>
                `
              )
              .join("");
          }
        }
      })
      .catch(() => {});
  }

  if (bellBadge || sideBadge) {
    refreshNotifications();
    setInterval(refreshNotifications, 30000);
  }
  window.PG.refreshNotifications = refreshNotifications;

  // Image Lightbox Helper
  window.PG.openLightbox = function (src, title) {
    const modalEl = document.getElementById("pgLightboxModal");
    if (!modalEl || typeof bootstrap === "undefined") return;
    modalEl.querySelector("#pgLightboxImg").src = src;
    modalEl.querySelector("#pgLightboxTitle").textContent = title || "Image Preview";
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
  };

  // =========================================================================
  // PWA: Service Worker Registration & Standalone Install Prompt
  // =========================================================================
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {});
    });
  }

  let deferredInstallPrompt = null;
  const installButtons = () => document.querySelectorAll("[data-pg-install-trigger]");

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    installButtons().forEach((btn) => btn.classList.remove("d-none"));
  });

  window.addEventListener("appinstalled", () => {
    deferredInstallPrompt = null;
    installButtons().forEach((btn) => btn.classList.add("d-none"));
    if (window.PG.toast) {
      window.PG.toast("PHOTO GUARD AI installed on your device!", "success");
    }
  });

  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-pg-install-trigger]");
    if (!btn || !deferredInstallPrompt) return;
    btn.disabled = true;
    try {
      deferredInstallPrompt.prompt();
      await deferredInstallPrompt.userChoice;
    } catch {}
    deferredInstallPrompt = null;
    installButtons().forEach((b) => {
      b.disabled = false;
      b.classList.add("d-none");
    });
  });
})();
