import { useCallback, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { apiFetch } from "../api";
import { roleLabel, ruleLabel, severityLabel } from "../ruleInfo";
import {
  IconAlert,
  IconBrain,
  IconExternal,
  IconFlask,
  IconGraph,
  IconGrid,
  IconLogout,
  IconMenu,
  IconRefresh,
  IconSearch,
  IconServer,
  IconShield
} from "./Icons";
import IncidentDrawer from "./IncidentDrawer";

const PAGE_TITLES = {
  "/console": "Vue d’ensemble",
  "/console/search": "Recherche dans les journaux",
  "/console/incidents": "Incidents",
  "/console/access": "Accès et blocages",
  "/console/graph": "Carte des attaques",
  "/console/ai": "Détection IA",
  "/console/cluster": "Infrastructure et audit",
  "/console/sim": "Banc d’essai"
};

export default function ConsoleLayout() {
  const navigate = useNavigate();
  const location = useLocation();
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [overview, setOverview] = useState(null);
  const [sseStatus, setSseStatus] = useState("connecting");
  const [toast, setToast] = useState(null);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const lastRequest = useRef(0);

  const reloadOverview = useCallback(async () => {
    const request = ++lastRequest.current;
    setRefreshing(true);
    try {
      const data = await apiFetch("/api/dashboard/overview");
      if (request === lastRequest.current) setOverview(data); // une reponse lente n'ecrase pas une plus recente
    } catch (err) {
      if (err.status === 401) navigate("/console/login", { replace: true });
    } finally {
      setRefreshing(false);
    }
  }, [navigate]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await apiFetch("/api/dashboard/auth/me");
        if (!active) return;
        setUser(res.user);
        setAuthChecked(true);
      } catch {
        if (active) navigate("/console/login", { replace: true });
      }
    })();
    return () => { active = false; };
  }, [navigate]);

  useEffect(() => {
    if (!authChecked || !user) return;
    reloadOverview();
    const timer = setInterval(reloadOverview, 20000);
    return () => clearInterval(timer);
  }, [authChecked, user, reloadOverview]);

  useEffect(() => {
    if (!authChecked || !user) return;
    let es;
    let retry;
    const connect = () => {
      es = new EventSource("/api/stream", { withCredentials: true });
      es.onopen = () => setSseStatus("live");
      es.onerror = () => {
        setSseStatus("off");
        // Apres un redemarrage du site, le navigateur abandonne : on reessaie nous-memes
        if (es.readyState === EventSource.CLOSED) retry = setTimeout(connect, 5000);
      };
      es.onmessage = (evt) => {
        try {
          const payload = JSON.parse(evt.data);
          if (payload.type === "connected") {
            setSseStatus("live");
          } else if (payload.type === "alert") {
            setToast(payload);
            reloadOverview();
          }
        } catch {
          // Ignorer keepalive ou message non JSON
        }
      };
    };
    connect();
    return () => {
      clearTimeout(retry);
      es.close();
    };
  }, [authChecked, user, reloadOverview]);

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  async function handleLogout() {
    try {
      await apiFetch("/api/dashboard/auth/logout", { method: "POST" });
    } catch {
      // Redirection quand meme
    }
    navigate("/console/login", { replace: true });
  }

  if (!authChecked) {
    return (
      <div className="auth-screen">
        <div className="panel" style={{ maxWidth: 360, textAlign: "center" }}>
          Chargement de la console Assas…
        </div>
      </div>
    );
  }

  const demoMode = overview ? Boolean(overview.demo_mode) : null;
  const openCount = overview?.kpis?.open_incidents ?? 0;
  const blockedCount = overview?.kpis?.blocked_ips ?? 0;
  const title = PAGE_TITLES[location.pathname] || "Console Assas";

  return (
    <div className="console-shell">
      <aside className={`console-sidebar ${menuOpen ? "open" : ""}`} aria-label="Navigation principale">
        <div className="sidebar-brand">
          <img src="/brand/assas-logo-console.svg" alt="Assas" className="sidebar-brand-logo" />
          <span className="sidebar-brand-sub">SIEM</span>
        </div>

        <nav className="sidebar-nav">
          <div className="sidebar-section-label">Supervision</div>
          <NavLink to="/console" end className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconGrid />
            <span>Vue d’ensemble</span>
          </NavLink>
          <NavLink to="/console/search" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconSearch />
            <span>Recherche</span>
          </NavLink>
          <NavLink to="/console/incidents" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconAlert />
            <span>Incidents</span>
            {openCount > 0 && <span className="nav-badge">{openCount}</span>}
          </NavLink>
          <NavLink to="/console/access" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconShield />
            <span>Accès et blocages</span>
            {blockedCount > 0 && <span className="nav-badge">{blockedCount}</span>}
          </NavLink>

          <div className="sidebar-section-label">Analyse et système</div>
          <NavLink to="/console/graph" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconGraph />
            <span>Carte des attaques</span>
          </NavLink>
          <NavLink to="/console/ai" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconBrain />
            <span>Détection IA</span>
          </NavLink>
          <NavLink to="/console/cluster" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <IconServer />
            <span>Cluster et audit</span>
          </NavLink>

          {demoMode === true && (
            <>
              <div className="sidebar-section-label">Validation</div>
              <NavLink to="/console/sim" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                <IconFlask />
                <span>Banc d’essai</span>
              </NavLink>
            </>
          )}
        </nav>

        <div className="sidebar-footer">
          {demoMode === true && (
            <a href="/site/login" target="_blank" rel="noreferrer" className="btn btn-ghost btn-sm" style={{ width: "100%", justifyContent: "flex-start" }}>
              <IconExternal size={16} />
              Ouvrir le site surveillé
            </a>
          )}
          <div className="user-chip">
            <div>
              <div className="user-chip-name">{user?.nom}</div>
              <div className="user-chip-role">{roleLabel(user?.role)}</div>
            </div>
            <button type="button" className="btn btn-ghost btn-icon" onClick={handleLogout} title="Se déconnecter" aria-label="Se déconnecter">
              <IconLogout size={17} />
            </button>
          </div>
        </div>
      </aside>

      <div className="console-main">
        <header className="console-topbar">
          <div className="topbar-left">
            <button type="button" className="btn btn-icon mobile-menu-btn" onClick={() => setMenuOpen((o) => !o)} aria-label="Ouvrir le menu">
              <IconMenu />
            </button>
            <h1 className="topbar-title">{title}</h1>
          </div>

          <div className="topbar-right">
            {demoMode !== null && (
              <span className={`mode-pill ${demoMode ? "" : "prod"}`}>
                {demoMode ? "Mode démonstration" : "Mode production"}
              </span>
            )}
            <span className={`sse-pill ${sseStatus === "live" ? "live" : sseStatus === "off" ? "off" : ""}`}>
              <span className="sse-dot" />
              {sseStatus === "live" ? "Flux temps réel actif" : sseStatus === "off" ? "Flux interrompu" : "Connexion au flux…"}
            </span>
            <button type="button" className="btn btn-sm" onClick={reloadOverview} disabled={refreshing}>
              <IconRefresh size={16} />
              {refreshing ? "Actualisation…" : "Actualiser"}
            </button>
          </div>
        </header>

        <main className="console-content">
          <Outlet
            context={{
              user,
              overview,
              reloadOverview,
              openIncident: (id) => setSelectedIncident(id),
              demoMode: Boolean(overview?.demo_mode),
              rateLimitPerMin: overview?.rate_limit_per_min ?? 20
            }}
          />
        </main>
      </div>

      {toast && (
        <div className="toast-alert" role="alert">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
            <strong style={{ color: "var(--crit-text)" }}>
              Nouvelle alerte — {severityLabel(toast.gravite)}
            </strong>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setToast(null)}>Fermer</button>
          </div>
          <div style={{ fontSize: 14 }}>
            {ruleLabel(toast.regle)} depuis <span className="mono">{toast.ip}</span>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() => {
                setSelectedIncident(toast.incident_id);
                setToast(null);
              }}
            >
              Ouvrir l’incident #{toast.incident_id}
            </button>
          </div>
        </div>
      )}

      <IncidentDrawer
        incidentId={selectedIncident}
        onClose={() => setSelectedIncident(null)}
        onUpdated={reloadOverview}
      />
    </div>
  );
}
