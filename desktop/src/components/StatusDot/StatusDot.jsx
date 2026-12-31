import styles from "./StatusDot.module.css";

// "blocked": the tunnel is down and its kill switch holds; "reconnecting":
// always-on is bringing it back.
export function StatusDot({ status }) {
  const cls = status === "connected" ? styles.connected
    : status === "blocked" || status === "reconnecting" ? styles.held : "";
  return <span className={`${styles.dot} ${cls}`} title={status === "blocked" ? "Down; traffic blocked by its kill switch" : status === "reconnecting" ? "Reconnecting" : undefined} />;
}
