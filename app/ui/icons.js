// Crisp inline SVG icons for ClickGuard (no external CDNs)

const wrap = (body, cls = "icon", vb = "0 0 24 24") =>
  `<svg viewBox="${vb}" class="${cls}" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;

export const icons = {
  logo: `<svg viewBox="0 0 24 24" class="brand-logo" aria-hidden="true">
    <path d="M12 2.2 4.2 5.2v6c0 5.1 3.3 9.5 7.8 11 4.5-1.5 7.8-5.9 7.8-11v-6L12 2.2Z" class="shield-body"/>
    <path d="m8.6 12.1 2.4 2.4 4.6-4.9" class="shield-tick"/>
  </svg>`,

  // Navigation
  overview: wrap(`<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>`),
  network: wrap(`<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18 13.5 13.5 0 0 1 0-18Z"/>`),
  scan: wrap(`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M9.5 12a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0"/><path d="m14 14 2 2"/>`),
  protect: wrap(`<rect x="4" y="11" width="16" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`),
  activity: wrap(`<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>`),
  tools: wrap(`<path d="m14.7 6.3 3 3L8 19H5v-3l9.7-9.7Z"/><path d="m12.5 8.5 3 3"/>`),

  // Layers
  clipboard: wrap(`<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>`),
  process: wrap(`<rect x="4" y="4" width="16" height="16" rx="2"/><path d="m8 9 3 3-3 3"/><path d="M13 15h3"/>`),
  tripwire: wrap(`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><circle cx="12" cy="11" r="2.2"/><path d="M12 13.2V16"/>`),
  tamper: wrap(`<path d="M12 3v3m0 12v3M3 12h3m12 0h3"/><circle cx="12" cy="12" r="5"/>`),

  // Status & severity
  checkCircle: wrap(`<circle cx="12" cy="12" r="9"/><path d="m8.5 12.2 2.3 2.3 4.7-4.8"/>`),
  alertTriangle: wrap(`<path d="M10.3 3.9 1.8 18.2A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.8L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>`),
  alertOctagon: wrap(`<polygon points="7.9 2 16.1 2 22 7.9 22 16.1 16.1 22 7.9 22 2 16.1 2 7.9"/><path d="M12 8v4"/><path d="M12 16h.01"/>`),
  infoCircle: wrap(`<circle cx="12" cy="12" r="9"/><path d="M12 16v-4"/><path d="M12 8h.01"/>`),
  shieldCheck: wrap(`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>`),
  shieldAlert: wrap(`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M12 8v4"/><path d="M12 16h.01"/>`),
  shieldOff: wrap(`<path d="M19.7 14a12.5 12.5 0 0 0 .3-2V5l-8-3-3.2 1.2"/><path d="M4.7 4.7 4 5v7c0 6 8 10 8 10a13 13 0 0 0 5-3.4"/><path d="m2 2 20 20"/>`),

  // UI actions
  sun: wrap(`<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/>`),
  moon: wrap(`<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/>`),
  chevronDown: wrap(`<path d="m6 9 6 6 6-6"/>`),
  search: wrap(`<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>`),
  refresh: wrap(`<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.7 2.6L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.7-2.6L21 16"/><path d="M16 16h5v5"/>`),
  pause: wrap(`<rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/>`),
  play: wrap(`<polygon points="6 4 20 12 6 20 6 4"/>`),
  folder: wrap(`<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/>`),
  userShield: wrap(`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><circle cx="12" cy="10" r="2.5"/><path d="M8.5 16.5a4.5 4.5 0 0 1 7 0"/>`),
  x: wrap(`<path d="M18 6 6 18M6 6l12 12"/>`),
  ban: wrap(`<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>`),
  trash: wrap(`<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/>`),
  plus: wrap(`<path d="M12 5v14M5 12h14"/>`),
  layers: wrap(`<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>`),
};

export function severityMeta(sev) {
  const key = String(sev || "").toLowerCase();
  switch (key) {
    case "critical":
      return { key: "critical", label: "Critical", icon: icons.alertOctagon };
    case "high":
      return { key: "high", label: "High", icon: icons.alertTriangle };
    case "medium":
      return { key: "medium", label: "Medium", icon: icons.alertTriangle };
    case "low":
      return { key: "low", label: "Low", icon: icons.infoCircle };
    default:
      return { key: "ok", label: "Normal", icon: icons.checkCircle };
  }
}
