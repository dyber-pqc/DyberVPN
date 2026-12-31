// DyberVPN Desktop Client UI — Enterprise Edition
// Copyright 2026 Dyber, Inc.
//
// Post-Quantum VPN for Infrastructure You Control
// Open Source - Self-Hosted - NIST FIPS 203 / 204 algorithms

import { useState, useEffect, useCallback, useRef } from "react";
import { usePage } from "./router/RouterContext";
import { invoke, isTauri, listen } from "./lib/tauri";
import { loadSettings, saveSettings, loadTunnels, saveTunnels } from "./lib/store";
import { tunnelFromConfig } from "./lib/tunnels";
import { protectionRequest, describeProtection, isActiveStatus, launchTunnelIndex } from "./lib/protection";
import { APP_VERSION } from "./lib/version";
import { useUptime } from "./hooks/useUptime";
import { useTraffic } from "./hooks/useTraffic";
import { Icon } from "./components/Icon";
import { WindowControls } from "./components/WindowControls/WindowControls";
import { ContextMenu } from "./components/ContextMenu/ContextMenu";
import { ConfirmModal } from "./components/ConfirmModal/ConfirmModal";
import { InputModal } from "./components/InputModal/InputModal";
import { Toast } from "./components/Toast/Toast";
import { TunnelsPage } from "./pages/TunnelsPage/TunnelsPage";
import { KeyManagerPage } from "./pages/KeyManagerPage/KeyManagerPage";
import { SettingsPage } from "./pages/SettingsPage/SettingsPage";
import { AboutPage } from "./pages/AboutPage/AboutPage";
import styles from "./App.module.css";

const timeNow = () => new Date().toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });

// ═══════════════════════════════════════════════════════════
// NAVIGATION ITEMS
// ═══════════════════════════════════════════════════════════
const NAV_ITEMS = [
  { id: "tunnels", label: "Tunnels", icon: "lock" },
  { id: "keys", label: "Keys", icon: "key" },
  { id: "settings", label: "Settings", icon: "gear" },
  { id: "about", label: "About", icon: "info" },
];

// ═══════════════════════════════════════════════════════════
// MAIN APP
// ═══════════════════════════════════════════════════════════
export default function App() {
  const { page, navigate } = usePage();

  // ─── Tunnel state ────────────────────────────────────────
  const [tunnels, setTunnels] = useState([]);
  const [selected, setSelected] = useState(0);
  const [connecting, setConnecting] = useState(false);
  const [logs, setLogs] = useState([{ time: "\u2014", level: "ok", msg: `DyberVPN v${APP_VERSION}${isTauri() ? "" : " \u2014 demo mode (simulated data, no backend)"}` }]);
  const [ctxMenu, setCtxMenu] = useState(null);
  const [confirmDelete, setConfirmDelete] = useState(null);
  const [renameTarget, setRenameTarget] = useState(null);
  const [toasts, setToasts] = useState([]);
  const [loaded, setLoaded] = useState(false);
  const connectingRef = useRef(false);

  // ─── Settings state ──────────────────────────────────────
  const [settings, setSettings] = useState(null);
  const [auditLog, setAuditLog] = useState([]);
  // `dybervpn lockdown status` as last read ({ error } if it could not be).
  const [lockdownStatus, setLockdownStatus] = useState(null);

  // ─── Persistence: load on mount ────────────────────────
  const tunnelsRef = useRef(tunnels);
  tunnelsRef.current = tunnels;
  // Latest settings, so back-to-back updates never overwrite each other with
  // a stale snapshot (enrollment writes several keys in one go).
  const settingsRef = useRef(null);

  useEffect(() => {
    (async () => {
      const [savedSettings, savedTunnels] = await Promise.all([loadSettings(), loadTunnels()]);
      settingsRef.current = savedSettings;
      setSettings(savedSettings);
      setTunnels(savedTunnels);
      setLoaded(true);

      setAuditLog([
        { time: timeNow(), event: "app_start", detail: `DyberVPN v${APP_VERSION} initialized${isTauri() ? "" : " (demo mode)"}`, severity: "info" },
        { time: timeNow(), event: "config_load", detail: `Loaded ${savedTunnels.length} tunnel configuration${savedTunnels.length === 1 ? "" : "s"}`, severity: "info" },
      ]);
    })();
  }, []);

  // ─── Auto-connect / always-on at launch ──────────────────
  // Connects the last-used tunnel (else the first) when always-on or
  // auto-connect is set.
  const autoConnectDone = useRef(false);
  useEffect(() => {
    if (!loaded || !settings || autoConnectDone.current) return;
    autoConnectDone.current = true;
    const idx = launchTunnelIndex(tunnels, settings);
    if (idx >= 0 && !isActiveStatus(tunnels[idx].status)) {
      addLog("info", `${settings.alwaysOn ? "Always-on" : "Auto-connect"}: connecting ${tunnels[idx].name}...`);
      setSelected(idx);
      connectTunnel(idx);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded, settings, tunnels.length]);

  // ─── Lockdown: show what is in force, not what was saved ─
  const refreshLockdown = useCallback(async () => {
    try {
      const st = await invoke("get_lockdown_status");
      setLockdownStatus(st);
      if (st && settingsRef.current && !!settingsRef.current.lockdownMode !== !!st.enabled) {
        const next = { ...settingsRef.current, lockdownMode: !!st.enabled };
        settingsRef.current = next;
        setSettings(next);
        try { await saveSettings(next); } catch (_) {}
      }
      return st;
    } catch (e) {
      setLockdownStatus({ error: String(e) });
      return null;
    }
  }, []);
  useEffect(() => { if (loaded) refreshLockdown(); }, [loaded, refreshLockdown]);

  // ─── Derived ─────────────────────────────────────────────
  const tunnel = tunnels[selected];
  const isConnected = tunnel?.status === "connected";
  const uptime = useUptime(isConnected);
  const traffic = useTraffic(isConnected, tunnel?.id);

  // ─── Toast helper ───────────────────────────────────────
  const addToast = useCallback((type, message) => {
    setToasts(prev => [...prev, { id: Date.now() + Math.random(), type, message }]);
  }, []);

  const dismissToast = useCallback((id) => {
    setToasts(prev => prev.filter(t => t.id !== id));
  }, []);

  // ─── Helpers ─────────────────────────────────────────────
  const updateSettings = useCallback(async (patch) => {
    const next = { ...settingsRef.current, ...patch };
    settingsRef.current = next;
    setSettings(next);
    try { await saveSettings(next); }
    catch (_) { addToast("error", "Failed to save settings"); }
    const time = timeNow();
    setAuditLog(prev => [
      ...Object.entries(patch).map(([key, value]) => ({ time, event: "setting_change", detail: `${key} \u2192 ${JSON.stringify(value)}`, severity: "info" })),
      ...prev,
    ]);
  }, [addToast]);
  const updateSetting = useCallback((key, value) => updateSettings({ [key]: value }), [updateSettings]);

  // ─── Persist tunnels on any change ─────────────────────
  const prevTunnelsJson = useRef("");
  useEffect(() => {
    if (!loaded) return;
    const json = JSON.stringify(tunnels.map(({ status, ...rest }) => rest));
    if (json !== prevTunnelsJson.current) {
      prevTunnelsJson.current = json;
      saveTunnels(tunnels);
    }
  }, [tunnels, loaded]);

  const addLog = useCallback((level, msg) => {
    const now = new Date();
    const time = [now.getHours(), now.getMinutes(), now.getSeconds()].map(n => String(n).padStart(2, "0")).join(":");
    setLogs(prev => [{ time, level, msg }, ...prev].slice(0, 500));
  }, []);

  // `extra` carries runtime-only fields (protection report, reconnect info);
  // saveTunnels strips them along with `status`.
  const setTunnelStatus = (id, status, extra = {}) =>
    setTunnels(prev => prev.map(t => t.id === id ? { ...t, status, ...extra } : t));
  const pushAudit = (event, detail, severity = "info") =>
    setAuditLog(prev => [{ time: timeNow(), event, detail, severity }, ...prev]);

  // Connect the tunnel at `idx`. Only reports success when the backend does:
  // a failed connect in the desktop app must never show as a secure tunnel.
  const connectTunnel = async (idx) => {
    const t = tunnelsRef.current[idx];
    if (!t || connectingRef.current) return;
    if (isTauri() && !t.configPath) {
      addToast("error", `Tunnel "${t.name}" has no config file \u2014 re-import it`);
      return;
    }
    connectingRef.current = true;
    setConnecting(true);
    const wasHeld = t.status === "blocked" || t.status === "reconnecting";
    const request = protectionRequest(settingsRef.current);
    addLog("info", `Starting tunnel ${t.name} (${t.configPath || "no config"})`);
    try {
      // Resolves only once `dybervpn up` confirmed the tunnel and every
      // requested protection; the report says what is actually in force.
      const report = await invoke("connect_tunnel", { tunnelId: t.id, configPath: t.configPath || "", protection: request });
      if (!isTauri()) {
        // Demo mode: narrate a simulated handshake.
        addLog("info", `[demo] Initiating PQ handshake with ${t.endpoint}`);
        if (t.mode !== "classic") addLog("info", "[demo] ML-KEM-768 encapsulation complete");
        addLog("ok", "[demo] Simulated tunnel established (no protection is enforced in demo mode)");
      } else {
        addLog("ok", `Tunnel ${t.name} started (${t.mode}): ${describeProtection(report)}`);
      }
      if (report?.warning) addLog("warn", `${t.name}: ${report.warning}`);
      setTunnelStatus(t.id, "connected", { protection: report || null, reconnect: null });
      pushAudit("tunnel_up", `${t.name} connected (${t.mode}; ${describeProtection(report)})`);
      if (settingsRef.current?.lastTunnelId !== t.id) updateSettings({ lastTunnelId: t.id });
    } catch (e) {
      addLog("error", `Failed to start ${t.name}: ${e}`);
      addToast("error", `Connect failed: ${e}`);
      // A tunnel whose kill switch was holding keeps holding after a failed
      // connect; anything else is down.
      setTunnelStatus(t.id, wasHeld && t.protection ? "blocked" : "disconnected", wasHeld ? {} : { protection: null });
      pushAudit("tunnel_error", `${t.name}: ${e}`, "error");
    } finally {
      connectingRef.current = false;
      setConnecting(false);
    }
  };

  const disconnectTunnel = async (idx) => {
    const t = tunnelsRef.current[idx];
    if (!t || connectingRef.current) return;
    connectingRef.current = true;
    setConnecting(true);
    addLog("info", `Shutting down tunnel ${t.name}...`);
    try {
      await invoke("disconnect_tunnel", { tunnelId: t.id });
      addLog("info", `Tunnel ${t.name} disconnected${t.protection?.kill_switch || t.protection?.dns_leak_protection ? "; kill switch and DNS changes removed" : ""}`);
      setTunnelStatus(t.id, "disconnected", { protection: null, reconnect: null });
      pushAudit("tunnel_down", `${t.name} disconnected`);
    } catch (e) {
      // The process is stopped, but `dybervpn down` failed: its kill switch
      // or DNS changes may still be in force. Say so and allow a retry.
      addLog("error", `Disconnect failed for ${t.name}: ${e}`);
      addToast("error", `Disconnect failed: ${e}`);
      setTunnelStatus(t.id, "blocked", { reconnect: null });
    } finally {
      connectingRef.current = false;
      setConnecting(false);
    }
  };

  const toggleConnection = (idx = selected) => {
    const t = tunnelsRef.current[idx];
    if (!t) return;
    return isActiveStatus(t.status) ? disconnectTunnel(idx) : connectTunnel(idx);
  };

  // Backend notifications: tunnel process output, unexpected exits and
  // always-on reconnects.
  useEffect(() => {
    const subs = [
      listen("tunnel-exited", (event) => {
        const { tunnel_id: id, reason, blocking } = event?.payload || {};
        const t = tunnelsRef.current.find(x => x.id === id);
        if (!t || (t.status !== "connected" && t.status !== "reconnecting")) return;
        const why = reason || "process exited";
        if (blocking) {
          // Fail closed: the kill switch / DNS lock stays until reconnect or disconnect.
          setTunnelStatus(id, "blocked", { reconnect: null });
          addLog("error", `Tunnel ${t.name} stopped unexpectedly: ${why}. Its kill switch / DNS lock stays on until you reconnect or disconnect.`);
          addToast("error", `Tunnel ${t.name} went down — traffic stays blocked until you reconnect or disconnect`);
        } else {
          setTunnelStatus(id, "disconnected", { protection: null, reconnect: null });
          addLog("error", `Tunnel ${t.name} stopped unexpectedly: ${why}`);
          addToast("error", `Tunnel ${t.name} went down`);
        }
        pushAudit("tunnel_exit", `${t.name}: ${why}`, "error");
      }),
      listen("tunnel-reconnecting", (event) => {
        const { tunnel_id: id, attempt, delay_secs: delay, reason, blocking } = event?.payload || {};
        const t = tunnelsRef.current.find(x => x.id === id);
        if (!t) return;
        setTunnelStatus(id, "reconnecting", { reconnect: { attempt, delay, blocking: !!blocking } });
        addLog("warn", `Always-on: ${t.name} is down (${reason || "process exited"}); reconnect attempt ${attempt} in ${delay}s${blocking ? ", traffic blocked meanwhile" : ""}`);
        if (attempt === 1) {
          addToast("warn", `Tunnel ${t.name} went down — reconnecting${blocking ? " (traffic blocked meanwhile)" : ""}`);
          pushAudit("tunnel_exit", `${t.name}: ${reason || "process exited"}; always-on reconnecting`, "warn");
        }
      }),
      listen("tunnel-reconnected", (event) => {
        const { tunnel_id: id, protection } = event?.payload || {};
        const t = tunnelsRef.current.find(x => x.id === id);
        if (!t) return;
        setTunnelStatus(id, "connected", { protection: protection || null, reconnect: null });
        addLog("ok", `Always-on: ${t.name} reconnected: ${describeProtection(protection)}`);
        addToast("success", `Tunnel ${t.name} reconnected`);
        pushAudit("tunnel_up", `${t.name} reconnected by always-on (${describeProtection(protection)})`);
      }),
      listen("tunnel-log", (event) => {
        const { tunnel_id: id, line } = event?.payload || {};
        if (!line) return;
        const t = tunnelsRef.current.find(x => x.id === id);
        const level = /\bERROR\b/i.test(line) ? "error" : /\bWARN(ING)?\b/i.test(line) ? "warn" : "info";
        addLog(level, `${t ? `[${t.name}] ` : ""}${line}`);
      }),
    ];
    return () => subs.forEach(p => p && p.then(unlisten => typeof unlisten === "function" && unlisten()));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const deleteTunnel = (idx) => {
    if (isActiveStatus(tunnels[idx].status)) { addToast("warn", `Cannot delete active tunnel \u2014 disconnect first`); return; }
    addLog("info", `Removed tunnel: ${tunnels[idx].name}`);
    setTunnels(prev => prev.filter((_, i) => i !== idx));
    if (selected >= idx && selected > 0) setSelected(s => s - 1);
    setConfirmDelete(null);
  };

  const duplicateTunnel = (idx) => {
    const src = tunnels[idx];
    setTunnels(prev => [...prev.slice(0, idx + 1), { ...src, id: `${src.id}-copy-${Date.now()}`, name: `${src.name} (copy)`, status: "disconnected" }, ...prev.slice(idx + 1)]);
    addLog("info", `Duplicated tunnel: ${src.name}`);
  };

  const handleImport = async (path) => {
    const existing = tunnelsRef.current.findIndex(t => t.configPath === path);
    if (existing >= 0) {
      setSelected(existing);
      addToast("info", `Already imported as "${tunnelsRef.current[existing].name}"`);
      return;
    }
    try {
      const config = await invoke("import_config", { path });
      setTunnels(prev => [...prev, tunnelFromConfig(config, path)]);
      addLog("info", `Imported config: ${path}`);
      addToast("success", `Imported: ${path.split(/[\\/]/).pop()}`);
    } catch (e) { addLog("error", `Import failed: ${e}`); addToast("error", `Import failed: ${e}`); }
  };

  const browseFile = async () => { try { return await invoke("pick_config_file"); } catch (_) { return null; } };

  const handleTunnelContext = (e, idx) => { e.preventDefault(); e.stopPropagation(); setCtxMenu({ x: e.clientX, y: e.clientY, idx }); };

  const contextItems = ctxMenu ? [
    { icon: isActiveStatus(tunnels[ctxMenu.idx]?.status) ? "\u23F9" : "\u25B6", label: isActiveStatus(tunnels[ctxMenu.idx]?.status) ? "Disconnect" : "Connect", action: () => { setSelected(ctxMenu.idx); toggleConnection(ctxMenu.idx); } },
    { separator: true },
    { icon: "\u2750", label: "Duplicate", action: () => duplicateTunnel(ctxMenu.idx), shortcut: "Ctrl+D" },
    { icon: "\u270E", label: "Edit Name", action: () => setRenameTarget(ctxMenu.idx) },
    { icon: "\u2192", label: "Show Config Path", action: () => addLog("info", `Config: ${tunnels[ctxMenu.idx].configPath || "No file path"}`) },
    { separator: true },
    { icon: "\u2715", label: "Delete Tunnel", danger: true, action: () => setConfirmDelete(ctxMenu.idx), shortcut: "Del" },
  ] : [];

  // ─── Keyboard shortcuts ──────────────────────────────────
  const shortcutState = useRef({});
  shortcutState.current = { page, selected, duplicateTunnel };
  useEffect(() => {
    const handler = (e) => {
      if (e.key === "Escape") { setCtxMenu(null); setConfirmDelete(null); setRenameTarget(null); return; }
      // Ctrl+D / Del act on the selected tunnel, as shown in the context menu,
      // but never while the user is typing or a dialog is open.
      const tag = e.target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable) return;
      const { page: pg, selected: sel, duplicateTunnel: dup } = shortcutState.current;
      if (pg !== "tunnels" || !tunnelsRef.current[sel] || document.querySelector("[role=dialog]")) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "d") { e.preventDefault(); dup(sel); }
      else if (e.key === "Delete") { e.preventDefault(); setConfirmDelete(sel); }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  // ═══════════════════════════════════════════════════════════
  // RENDER
  // ═══════════════════════════════════════════════════════════
  if (!loaded || !settings) return (
    <div className={styles.app} style={{ display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column", gap: "12px" }}>
      <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#34d399" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ animation: "pulse 1.5s ease-in-out infinite" }}>
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
      <span style={{ color: "#94a3b8", fontSize: "13px", letterSpacing: "0.05em" }}>Loading DyberVPN...</span>
    </div>
  );

  return (
    <div className={styles.app}>
      {/* Top bar */}
      <div className={styles.topBar}>
        <div data-tauri-drag-region="true" className={styles.brandArea}>
          <div className={styles.brandIcon}>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="white" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
          </div>
          <span className={styles.brandName}>DyberVPN</span>
        </div>
        <div data-tauri-drag-region="true" className={styles.navArea}>
          {NAV_ITEMS.map(n => (
            <div key={n.id} onClick={() => navigate(n.id)}
              className={`${styles.navTab} ${page === n.id ? styles.navTabActive : ""}`}>
              <span className={styles.navIcon}><Icon name={n.icon} size={12} /></span>{n.label}
            </div>
          ))}
        </div>
        {tunnels.some(t => t.status === "connected") && (
          <div className={styles.activePill}>
            <span className={styles.activeDot} />
            {tunnels.filter(t => t.status === "connected").length} ACTIVE
          </div>
        )}
        {tunnels.some(t => t.status === "blocked" || t.status === "reconnecting") && (
          <div className={styles.activePill} style={{ color: "#fbbf24", background: "rgba(245,158,11,0.1)", borderColor: "rgba(245,158,11,0.25)" }}
            title="A tunnel went down and its kill switch or DNS lock is holding until it reconnects or you disconnect it">
            {tunnels.some(t => t.status === "reconnecting") ? "RECONNECTING" : "TRAFFIC BLOCKED"}
          </div>
        )}
        <WindowControls />
      </div>

      {/* Main content */}
      <div className={styles.main}>
        {page === "tunnels" && (
          <TunnelsPage
            tunnels={tunnels} selected={selected} setSelected={setSelected}
            onContextMenu={handleTunnelContext}
            tunnel={tunnel} isConnected={isConnected} connecting={connecting}
            onToggleConnection={() => toggleConnection(selected)}
            onImport={handleImport} browseFile={browseFile}
            settings={settings} uptime={uptime} traffic={traffic}
            logs={logs} setLogs={setLogs}
          />
        )}
        {page === "keys" && <KeyManagerPage addLog={addLog} addToast={addToast} />}
        {page === "settings" && <SettingsPage settings={settings} updateSetting={updateSetting} updateSettings={updateSettings} auditLog={auditLog} setAuditLog={setAuditLog} addToast={addToast} tunnels={tunnels} setTunnels={setTunnels} lockdownStatus={lockdownStatus} setLockdownStatus={setLockdownStatus} refreshLockdown={refreshLockdown} addLog={addLog} />}
        {page === "about" && <AboutPage />}
      </div>

      {/* Overlays */}
      {ctxMenu && <ContextMenu x={ctxMenu.x} y={ctxMenu.y} items={contextItems} onClose={() => setCtxMenu(null)} />}
      {confirmDelete !== null && (
        <ConfirmModal
          title="Delete Tunnel"
          confirmLabel="Delete"
          onConfirm={() => deleteTunnel(confirmDelete)}
          onCancel={() => setConfirmDelete(null)}
        >
          Are you sure you want to delete <strong style={{ color: "#f87171" }}>{tunnels[confirmDelete]?.name}</strong>? This action cannot be undone.
        </ConfirmModal>
      )}
      {renameTarget !== null && (
        <InputModal
          title="Rename Tunnel"
          label="Tunnel name"
          defaultValue={tunnels[renameTarget]?.name || ""}
          confirmLabel="Rename"
          onConfirm={(name) => {
            setTunnels(prev => prev.map((t, i) => i === renameTarget ? { ...t, name } : t));
            addLog("info", `Renamed tunnel to: ${name}`);
            setRenameTarget(null);
          }}
          onCancel={() => setRenameTarget(null)}
        />
      )}
      <Toast toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
