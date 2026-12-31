import { Icon } from "../Icon";
import styles from "./SettingRow.module.css";

// `notEnforced`: the preference is saved but the client does not apply it yet.
// Shown explicitly so a security setting is never mistaken for an active protection.
export function SettingRow({ icon, label, desc, children, danger, last, notEnforced }) {
  const iconEl = typeof icon === "string" ? <Icon name={icon} size={15} /> : icon;
  return (
    <div className={`${styles.row} ${last ? styles.last : ""}`}>
      <div className={styles.left}>
        {iconEl && <span className={styles.icon}>{iconEl}</span>}
        <div className={styles.content}>
          <div className={`${styles.label} ${danger ? styles.labelDanger : ""}`}>
            {label}
            {notEnforced && (
              <span className={styles.notEnforced} title="Saved as a preference only. This version of the desktop client does not apply this setting yet.">
                NOT YET ENFORCED
              </span>
            )}
          </div>
          {desc && <div className={styles.desc}>{desc}</div>}
        </div>
      </div>
      <div className={styles.right}>{children}</div>
    </div>
  );
}
