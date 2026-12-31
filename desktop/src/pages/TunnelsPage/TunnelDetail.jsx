import { useState, useEffect, useRef } from "react";
import { invoke, isTauri } from "../../lib/tauri";
import { ShieldIcon } from "../../components/ShieldIcon";
import { protectionBadges } from "../../lib/protection";
import styles from "./TunnelDetail.module.css";

export function TunnelDetail({ tunnel, isConnected, connecting, onToggleConnection, settings, uptime, traffic, logs, setLogs }) {
  const [tab, setTab] = useState("status");
  const [peers, setPeers] = useState([]);
  const [peersError, setPeersError] = useState(null);
  const [peerLatency, setPeerLatency] = useState(null);
  const latencyTimer = useRef(null);

  // Fetch peers when tunnel changes
  useEffect(() => {
    setPeersError(null);
    if (!tunnel?.configPath) { setPeers([]); return; }
    let cancelled = false;
    (async () => {
      try {
        const result = await invoke("get_peers", { configPath: tunnel.configPath });
        if (!cancelled) setPeers(Array.isArray(result) ? result : []);
      } catch (e) {
        // Never invent peers for a real tunnel: show why they could not be read.
        if (!cancelled) { setPeers([]); setPeersError(String(e)); }
      }
    })();
    return () => { cancelled = true; };
  }, [tunnel?.id, tunnel?.configPath]);

  // Poll latency when connected
  useEffect(() => {
    if (!isConnected || !tunnel?.endpoint) { setPeerLatency(null); return; }
    let cancelled = false;
    const pollLatency = async () => {
      try {
        const ms = await invoke("ping_endpoint", { host: tunnel.endpoint });
        if (!cancelled && ms != null) setPeerLatency(ms);
      } catch (_) {
        if (!cancelled && !isTauri()) setPeerLatency(Math.floor(Math.random() * 20 + 5));
      }
    };
    pollLatency();
    latencyTimer.current = setInterval(pollLatency, 5000);
    return () => { cancelled = true; clearInterval(latencyTimer.current); };
  }, [isConnected, tunnel?.endpoint]);

  if (!tunnel) {
    return <div className={styles.empty}>No tunnels configured. Import a config to get started.</div>;
  }

  // Down but its kill switch / DNS lock holds, or always-on is reconnecting.
  const held = !connecting && (tunnel.status === "blocked" || tunnel.status === "reconnecting");
  const reconnecting = tunnel.status === "reconnecting";
  const badges = (isConnected || held) ? protectionBadges(tunnel.protection) : [];
  const statusLine = connecting ? "Performing PQ handshake\u2026"
    : isConnected ? "Quantum-Secure Tunnel Active"
    : reconnecting ? `Reconnecting\u2026 (attempt ${tunnel.reconnect?.attempt || 1}${tunnel.reconnect?.blocking ? ", traffic blocked meanwhile" : ""})`
    : held ? "Tunnel down \u2014 traffic blocked until you reconnect or disconnect"
    : "Not Connected";

  return (
    <div className={styles.panel}>
      {/* Connect button */}
      <div className={styles.connectArea}>
        <div className={styles.connectBtnWrap} style={{ animation: isConnected ? "glowPulse 3s ease-in-out infinite" : "none" }}>
          <div onClick={onToggleConnection} className={styles.connectBtn}
            style={{
              background: connecting ? "radial-gradient(circle at 40% 40%, #5b21b6, #4c1d95)" : isConnected ? "radial-gradient(circle at 40% 40%, #059669, #047857)" : "radial-gradient(circle at 40% 40%, #23233a, #1a1a2e)",
              border: connecting ? "3px solid rgba(139,92,246,0.5)" : isConnected ? "3px solid rgba(52,211,153,0.4)" : "3px solid rgba(75,85,99,0.3)",
              cursor: connecting ? "wait" : "pointer",
              animation: connecting ? "pulse 1.2s ease-in-out infinite" : "none",
            }}>
            {connecting ? (
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#c4b5fd" strokeWidth="2.5"><g style={{ animation: "spin 0.8s linear infinite", transformOrigin: "center" }}><path d="M12 2a10 10 0 0 1 10 10" strokeLinecap="round" /></g></svg>
            ) : isConnected ? (
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#6ee7b7" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><rect x="6" y="6" width="12" height="12" rx="2" /></svg>
            ) : (
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none"><polygon points="6,3 20,12 6,21" fill="#9ca3af" /></svg>
            )}
            <span className={styles.connectLabel} style={{ color: connecting ? "#c4b5fd" : isConnected ? "#6ee7b7" : "#9ca3af" }}>
              {connecting ? "HANDSHAKE" : isConnected ? "STOP" : held ? "DISCONNECT" : "CONNECT"}
            </span>
          </div>
        </div>
        <div className={styles.statusText} style={{ color: connecting ? "#a78bfa" : isConnected ? "#34d399" : held ? "#f59e0b" : "#6b7280" }}>
          <ShieldIcon connected={isConnected} size={22} />
          {statusLine}
        </div>
        {badges.length > 0 && (
          <div className={styles.protectionBadges} title="Protections confirmed by dybervpn for this tunnel">
            {badges.map(b => <span key={b.id} className={styles.protectionBadge}>{b.label}</span>)}
          </div>
        )}
        <div className={styles.tunnelInfo}>
          {tunnel.name} {"\u2022"} {tunnel.endpoint} {"\u2022"} {String(tunnel.mode || "").toUpperCase()}
        </div>
      </div>

      {/* Sub-tabs */}
      <div className={styles.tabs}>
        {["status", "peers", "logs", "config"].map(t => (
          <button key={t} onClick={() => setTab(t)} className={`${styles.tab} ${tab === t ? styles.tabActive : ""}`}>{t}</button>
        ))}
      </div>

      {/* Tab content */}
      <div className={styles.tabContent}>
        {tab === "status" && (
          <div className={styles.statusGrid}>
            {[
              { label: "RECEIVED", value: isConnected ? traffic.rx : "0 B", icon: "\u2193", color: "#34d399" },
              { label: "SENT", value: isConnected ? traffic.tx : "0 B", icon: "\u2191", color: "#a78bfa" },
              { label: "UPTIME", value: uptime, icon: "\u25F7", color: "#f59e0b" },
              { label: "LATENCY", value: isConnected ? traffic.latency : "\u2014", icon: "\u25C7", color: "#38bdf8" },
            ].map(s => (
              <div key={s.label} className={styles.statCard}>
                <div className={styles.statLabel}>{s.icon} {s.label}</div>
                <div className={`${styles.statValue} ${isConnected ? styles.statValueActive : styles.statValueInactive}`}>{s.value}</div>
              </div>
            ))}
            <div className={styles.cryptoBar}>
              <div className={styles.cryptoFields}>
                {[
                  { label: "KEY EXCHANGE", value: tunnel.mode === "classic" ? "X25519" : "ML-KEM-768 + X25519" },
                  { label: "AUTH", value: tunnel.mode === "pqonly" ? "ML-DSA-65" : "X25519 static (Noise IK)" },
                  { label: "CIPHER", value: "ChaCha20-Poly1305" },
                ].map(c => (
                  <div key={c.label}>
                    <div className={styles.cryptoFieldLabel}>{c.label}</div>
                    <div className={styles.cryptoFieldValue}>{c.value}</div>
                  </div>
                ))}
              </div>
              <div className={styles.cryptoBadges}>
                <div className={styles.badge} style={{
                  background: isConnected ? "rgba(52,211,153,0.1)" : "rgba(107,114,128,0.1)",
                  color: isConnected ? "#34d399" : "#6b7280",
                  border: `1px solid ${isConnected ? "rgba(52,211,153,0.2)" : "rgba(107,114,128,0.2)"}`,
                }}>{isConnected ? "\u25CF" : "\u25CB"} {tunnel.mode === "classic" ? "CLASSICAL" : tunnel.mode === "pqonly" ? "FIPS 203/204 ALGORITHMS" : "FIPS 203 ALGORITHM"}</div>
              </div>
            </div>
          </div>
        )}

        {tab === "logs" && (
          <div className={styles.logsAnim}>
            <div className={styles.logsClearRow}>
              <button onClick={() => setLogs([])} className={styles.logsClearBtn}>Clear Logs</button>
            </div>
            {logs.length === 0 && <div className={styles.logsEmpty}>No log entries.</div>}
            {logs.map((l, i) => (
              <div key={i} className={styles.logLine} style={{ animation: i === 0 ? "fadeIn 0.3s ease" : "none" }}>
                <span className={styles.logTime}>{l.time}</span>
                <span className={styles.logIcon} style={{ color: l.level === "ok" ? "#34d399" : l.level === "error" ? "#ef4444" : l.level === "warn" ? "#f59e0b" : "#4b5563" }}>
                  {l.level === "ok" ? "\u2713" : l.level === "error" ? "\u2717" : l.level === "warn" ? "\u26A0" : "\u00B7"}
                </span>
                <span style={{ color: l.level === "error" ? "#fca5a5" : l.level === "ok" ? "#86efac" : l.level === "warn" ? "#fcd34d" : "#94a3b8" }}>{l.msg}</span>
              </div>
            ))}
          </div>
        )}

        {tab === "peers" && (
          <div className={styles.peersAnim}>
            <div className={styles.peersHeader}>
              <div className={styles.peersLabel}>CONFIGURED PEERS ({peers.length})</div>
              <div className={styles.peersBadge} style={{
                background: isConnected ? "rgba(52,211,153,0.1)" : "rgba(107,114,128,0.1)",
                color: isConnected ? "#34d399" : "#6b7280",
                border: `1px solid ${isConnected ? "rgba(52,211,153,0.2)" : "rgba(107,114,128,0.2)"}`,
              }}>{isConnected ? "\u25CF TUNNEL UP" : "\u25CB OFFLINE"}</div>
            </div>
            {peersError && (
              <div className={styles.logsEmpty}>Could not read peers: {peersError}</div>
            )}
            {!peersError && peers.length === 0 && (
              <div className={styles.logsEmpty}>No peers configured.</div>
            )}
            {peers.map((peer, pi) => {
              const truncKey = (k) => k && k.length > 12 ? `${k.slice(0, 8)}...${k.slice(-4)}` : (k || "\u2014");
              const qualityPct = peerLatency != null
                ? (peerLatency < 20 ? 95 : peerLatency < 50 ? 85 : peerLatency < 100 ? 70 : peerLatency < 200 ? 50 : 30)
                : null;
              return (
                <div key={pi} className={styles.peerCard}>
                  <div className={styles.peerTop}>
                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <div className={styles.peerDot} style={{
                        background: isConnected ? "#34d399" : "#4b5563",
                        boxShadow: isConnected ? "0 0 8px rgba(52,211,153,0.5)" : "none",
                      }} />
                      <span className={styles.peerName}>Peer {peer.index}</span>
                    </div>
                    <span className={styles.peerEndpoint}>{peer.endpoint || tunnel.endpoint}</span>
                  </div>
                  <div className={styles.peerGrid}>
                    {[
                      ["Public Key", truncKey(peer.public_key), true],
                      ["PQ Public Key", peer.pq_public_key ? `ML-KEM-768: ${truncKey(peer.pq_public_key)}` : "\u2014", true],
                      ["Allowed IPs", peer.allowed_ips, false],
                      ["Latency", isConnected && peerLatency != null ? `${Math.round(peerLatency)} ms` : "\u2014", false],
                      ["Handshake Protocol", tunnel.mode === "classic" ? "Noise IK" : "Hybrid PQ Noise", false],
                      ["Keepalive", `${peer.keepalive}s`, false],
                      ["\u2193 Received", isConnected ? traffic.rx : "0 B", false],
                      ["\u2191 Sent", isConnected ? traffic.tx : "0 B", false],
                    ].map(([k, v, isKey]) => (
                      <div key={k}>
                        <div className={styles.peerFieldLabel}>{k.toUpperCase()}</div>
                        <div className={isKey ? styles.peerFieldValueKey : styles.peerFieldValue}>{v}</div>
                      </div>
                    ))}
                  </div>
                  {isConnected && qualityPct != null && (
                    <div className={styles.qualityBar}>
                      <div className={styles.qualityTrack}>
                        <div className={styles.qualityFill} style={{ width: `${qualityPct}%` }} />
                      </div>
                      <span className={styles.qualityLabel}>{qualityPct}% QUALITY</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {tab === "config" && (
          <div className={styles.configBlock}>
            <div><span className={styles.configComment}># {tunnel.name} (private keys are never shown)</span></div>
            <div style={{ height: 6 }} />
            <div><span className={styles.configSection}>[interface]</span></div>
            <div>name = <span className={styles.configString}>"{tunnel.interfaceName || "dvpn0"}"</span></div>
            <div>mode = <span className={styles.configString}>"{tunnel.mode}"</span></div>
            {tunnel.address && <div>address = <span className={styles.configString}>"{tunnel.address}"</span></div>}
            <div>private_key = <span className={styles.configSecret}>{"\u2022".repeat(22)}</span></div>
            {tunnel.mode !== "classic" && <div>pq_private_key = <span className={styles.configSecret}>{"\u2022".repeat(22)}</span></div>}
            {tunnel.mode === "pqonly" && <div>mldsa_private_key = <span className={styles.configSecret}>{"\u2022".repeat(22)}</span></div>}
            {(peers.length > 0 ? peers : [{ index: 0, endpoint: tunnel.endpoint }]).map(p => (
              <div key={p.index}>
                <div style={{ height: 6 }} />
                <div><span className={styles.configSection}>[[peer]]</span></div>
                {p.endpoint && <div>endpoint = <span className={styles.configString}>"{p.endpoint}"</span></div>}
                {p.allowed_ips && <div>allowed_ips = <span className={styles.configString}>"{p.allowed_ips}"</span></div>}
                {p.keepalive != null && <div>persistent_keepalive = <span className={styles.configNumber}>{p.keepalive}</span></div>}
              </div>
            ))}
            {tunnel.configPath && (
              <div className={styles.configSource}>
                <span className={styles.configComment}># Source: {tunnel.configPath}</span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
