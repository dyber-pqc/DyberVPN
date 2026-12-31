import { useState, useEffect, useRef } from "react";
import { Select } from "../Select/Select";
import styles from "./EnrollModal.module.css";

export function EnrollModal({ onConfirm, onCancel, defaultMode = "pqonly" }) {
  const [server, setServer] = useState("");
  const [token, setToken] = useState("");
  const [name, setName] = useState("");
  const [mode, setMode] = useState(["hybrid", "pqonly", "classic"].includes(defaultMode) ? defaultMode : "pqonly");
  const [showToken, setShowToken] = useState(false);
  const [allowPlaintext, setAllowPlaintext] = useState(false);
  const [enrolling, setEnrolling] = useState(false);
  const [error, setError] = useState(null);
  const serverRef = useRef(null);

  useEffect(() => { serverRef.current?.focus(); }, []);

  const scheme = server.trim().toLowerCase();
  const isPlaintext = scheme.startsWith("http://");
  const schemeOk = scheme.startsWith("https://") || (isPlaintext && allowPlaintext);
  const valid = server.trim() && token.trim() && name.trim() && schemeOk;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!valid || enrolling) return;
    setEnrolling(true);
    setError(null);
    try {
      await onConfirm({
        server: server.trim(),
        token: token.trim(),
        name: name.trim(),
        mode,
        insecure: isPlaintext && allowPlaintext,
      });
    } catch (err) {
      setError(String(err));
      setEnrolling(false);
    }
  };

  return (
    <div className={styles.overlay} onClick={onCancel}>
      <form className={styles.dialog} role="dialog" aria-modal="true" onClick={e => e.stopPropagation()} onSubmit={handleSubmit}>
        <div className={styles.title}>Enroll Device</div>
        <p className={styles.desc}>Connect to a DyberVPN Management Server for centralized policy distribution and fleet monitoring.</p>

        <label className={styles.label}>Server URL</label>
        <input
          ref={serverRef}
          type="text"
          value={server}
          onChange={e => setServer(e.target.value)}
          className={styles.input}
          placeholder="https://vpn.example.com:8443"
          spellCheck={false}
          disabled={enrolling}
        />
        {isPlaintext && (
          <div className={styles.warning}>
            <p>
              http:// sends your enrollment token and the issued configuration unencrypted.
              Put the enrollment server behind TLS and use https:// if you can.
            </p>
            <label className={styles.checkRow}>
              <input
                type="checkbox"
                checked={allowPlaintext}
                onChange={e => setAllowPlaintext(e.target.checked)}
                disabled={enrolling}
              />
              Allow plaintext HTTP (trusted network only)
            </label>
          </div>
        )}
        {server.trim() && !isPlaintext && !scheme.startsWith("https://") && (
          <div className={styles.hint}>The server URL must start with https://</div>
        )}

        <label className={styles.label}>Enrollment Token</label>
        <div className={styles.tokenRow}>
          <input
            type={showToken ? "text" : "password"}
            value={token}
            onChange={e => setToken(e.target.value)}
            className={styles.tokenInput}
            placeholder="Bearer token from your admin"
            spellCheck={false}
            disabled={enrolling}
          />
          <button type="button" className={styles.toggleBtn} onClick={() => setShowToken(v => !v)} tabIndex={-1}>
            {showToken ? "Hide" : "Show"}
          </button>
        </div>

        <label className={styles.label}>Device Name</label>
        <input
          type="text"
          value={name}
          onChange={e => setName(e.target.value)}
          className={styles.input}
          placeholder="my-laptop"
          spellCheck={false}
          disabled={enrolling}
        />

        <label className={styles.label}>Cryptographic Mode</label>
        <div className={styles.selectWrap}>
          <Select value={mode} onChange={setMode} options={[
            { value: "pqonly", label: "PQ-Only (recommended)" },
            { value: "hybrid", label: "Hybrid (no PQ authentication)" },
            { value: "classic", label: "Classic (WireGuard)" },
          ]} />
        </div>

        {error && <div className={styles.error}>{error}</div>}

        <div className={styles.actions}>
          <button type="button" onClick={onCancel} className={styles.cancelBtn} disabled={enrolling}>Cancel</button>
          <button type="submit" disabled={!valid || enrolling} className={styles.confirmBtn}>
            {enrolling ? "Enrolling..." : "Enroll"}
          </button>
        </div>
      </form>
    </div>
  );
}
