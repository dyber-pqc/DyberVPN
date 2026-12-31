// Tests for lib/protection.js. Run with `npm test` (node --test).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  protectionRequest, isActiveStatus, protectionBadges, describeProtection,
  launchTunnelIndex, heldTunnels, startAtLoginSupported,
} from "./protection.js";

const report = {
  interface: "dvpn0", os_interface: "dvpn0", kill_switch: true, dns_leak_protection: true,
  allow_lan: false, lockdown: false, blocking: true, dns_servers: ["10.200.200.1"],
};

test("request follows the settings", () => {
  assert.deepEqual(protectionRequest({ killSwitch: true, dnsLeakProtection: 0, allowLan: "yes" }),
    { killSwitch: true, dnsLeakProtection: false, allowLan: true });
  assert.deepEqual(protectionRequest(null), { killSwitch: false, dnsLeakProtection: false, allowLan: false });
});

test("active states", () => {
  for (const s of ["connected", "blocked", "reconnecting"]) assert.ok(isActiveStatus(s));
  for (const s of ["disconnected", undefined, "error"]) assert.ok(!isActiveStatus(s));
});

test("badges show only what the CLI confirmed", () => {
  assert.deepEqual(protectionBadges(report).map(b => b.id), ["kill", "dns"]);
  assert.match(protectionBadges(report)[1].label, /10\.200\.200\.1/);
  assert.deepEqual(protectionBadges({ ...report, kill_switch: false, dns_leak_protection: false, blocking: false }), []);
  assert.deepEqual(protectionBadges({ blocking: true, lockdown: true }).map(b => b.id), ["lockdown"]);
  assert.deepEqual(protectionBadges({ blocking: true }).map(b => b.id), ["blocking"]);
  assert.deepEqual(protectionBadges(null), []);
  assert.equal(protectionBadges({ ...report, allow_lan: true })[0].label, "KILL SWITCH (LAN ALLOWED)");
});

test("log summary", () => {
  assert.equal(describeProtection(report), "kill switch on, DNS locked to 10.200.200.1");
  assert.equal(describeProtection({}), "no kill switch or DNS leak protection");
  assert.equal(describeProtection(null), "no network protection");
});

test("launch tunnel: last used, else first, only with always-on or auto-connect", () => {
  const tunnels = [{ id: "a" }, { id: "b" }];
  assert.equal(launchTunnelIndex(tunnels, { alwaysOn: true, lastTunnelId: "b" }), 1);
  assert.equal(launchTunnelIndex(tunnels, { autoConnect: true, lastTunnelId: "gone" }), 0);
  assert.equal(launchTunnelIndex(tunnels, { autoConnect: true }), 0);
  assert.equal(launchTunnelIndex(tunnels, { lastTunnelId: "b" }), -1);
  assert.equal(launchTunnelIndex([], { alwaysOn: true }), -1);
});

test("held tunnels", () => {
  const st = { tunnels: [
    { interface: "dvpn0", kill_switch: true, running: false },
    { interface: "dvpn1", kill_switch: true, running: true },
    { interface: "dvpn2", kill_switch: false, dns_leak_protection: false, running: false },
  ] };
  assert.deepEqual(heldTunnels(st).map(t => t.interface), ["dvpn0"]);
  assert.deepEqual(heldTunnels(null), []);
});

test("start at login is Windows-only", () => {
  assert.ok(startAtLoginSupported("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"));
  assert.ok(!startAtLoginSupported("Mozilla/5.0 (X11; Linux x86_64)"));
  assert.ok(!startAtLoginSupported("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)"));
});
