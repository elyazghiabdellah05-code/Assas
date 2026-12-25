export function getCsrfToken() {
  const m = document.cookie.match(/(?:^|;\s*)assas_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

export async function ensureCsrfToken() {
  const existing = getCsrfToken();
  if (existing) return existing;
  try {
    const res = await fetch("/api/auth/csrf", { credentials: "include" });
    if (res.ok) {
      const data = await res.json();
      return data?.csrf_token || getCsrfToken();
    }
  } catch {
    // L'appel principal remontera l'erreur réseau
  }
  return getCsrfToken();
}

export async function apiFetch(path, options = {}) {
  const { headers: optHeaders, method = "GET", ...rest } = options;
  const upperMethod = method.toUpperCase();
  const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);
  const csrf = isMutating ? await ensureCsrfToken() : "";

  const res = await fetch(path, {
    credentials: "include",
    method: upperMethod,
    ...rest,
    headers: {
      ...(rest.body ? { "Content-Type": "application/json" } : {}),
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
      ...(optHeaders || {})
    }
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    const err = new Error(data?.detail || data?.message || `Erreur HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

const _dtFmt = new Intl.DateTimeFormat("fr-FR", {
  timeZone: "UTC",
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit"
});

export function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return `${_dtFmt.format(d)} UTC`;
}

const _shortFmt = new Intl.DateTimeFormat("fr-FR", {
  timeZone: "UTC",
  day: "2-digit",
  month: "2-digit",
  hour: "2-digit",
  minute: "2-digit"
});

export function fmtShort(iso) {
  const d = new Date(iso);
  return iso && !Number.isNaN(d.getTime()) ? _shortFmt.format(d) : "—";
}

export function fmtDay(iso) {
  const [y, m, d] = String(iso || "").split("-");
  return d ? `${d}/${m}/${y}` : "—";
}

export async function isDemoMode() {
  try {
    return Boolean((await apiFetch("/api/mode")).demo_mode);
  } catch {
    return false;
  }
}

export function fmtTtl(sec) {
  const s = Math.max(0, Number(sec) || 0);
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
}

export function fmtVolume(mo) {
  const v = Number(mo) || 0;
  if (v === 0) return "0 Mo";
  return `${v.toLocaleString("fr-FR", { minimumFractionDigits: 2, maximumFractionDigits: 3 })} Mo`;
}
