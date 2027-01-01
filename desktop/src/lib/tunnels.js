// DyberVPN — tunnel record helpers
// Copyright 2026 Dyber, Inc.

/**
 * Build a tunnel list entry from the result of the `import_config` command.
 * The display name comes from the file name: the config's `[interface] name`
 * is the OS interface (e.g. "dvpn0") and is usually the same for every tunnel.
 */
export function tunnelFromConfig(config, path, overrides = {}) {
  const file = String(path).split(/[\\/]/).pop() || String(path);
  return {
    id: `tunnel-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    name: file.replace(/\.toml$/i, "") || config?.name || "Imported",
    endpoint: config?.endpoint || "—",
    // A config without `mode` is pq-only since v0.4.
    mode: config?.mode || "pqonly",
    address: config?.address || null,
    interfaceName: config?.name || null,
    status: "disconnected",
    configPath: path,
    ...overrides,
  };
}
