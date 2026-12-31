-- Wireshark dissector for the DyberVPN post-quantum handshake messages.
-- Copyright 2026 Dyber, Inc.
--
-- Wireshark's built-in WireGuard dissector decodes message types 1-4
-- (classic handshake, cookie reply, transport data). DyberVPN adds types
-- 5-8, which it shows as bare UDP. This heuristic dissector claims exactly
-- those four types at their exact sizes and labels every field:
--
--   type 5  hybrid initiation   1332 = 148 classic init + 1184 ML-KEM-768 ek
--   type 6  hybrid response     1180 =  92 classic resp + 1088 ML-KEM-768 ct
--   type 7  pq-only initiation  4641 = 1332 + 3309 ML-DSA-65 signature
--   type 8  pq-only response    4489 = 1180 + 3309 ML-DSA-65 signature
--
-- Layout from boringtun/src/noise/hybrid_handshake.rs. Load it with
--   wireshark -X lua_script:tests/e2e/dybervpn.lua capture.pcap
--   tshark -X lua_script:tests/e2e/dybervpn.lua -r capture.pcap -Y dybervpn
-- or copy it to your personal Lua plugins folder (Help > About > Folders).

local MLKEM_EK = 1184
local MLKEM_CT = 1088
local MLDSA_SIG = 3309

local NAMES = {
    [5] = "Hybrid Handshake Initiation (ML-KEM-768 + X25519)",
    [6] = "Hybrid Handshake Response (ML-KEM-768 + X25519)",
    [7] = "PQ-only Handshake Initiation (ML-KEM-768 + X25519, ML-DSA-65)",
    [8] = "PQ-only Handshake Response (ML-KEM-768 + X25519, ML-DSA-65)",
}
local SIZES = { [5] = 148 + MLKEM_EK, [6] = 92 + MLKEM_CT,
                [7] = 148 + MLKEM_EK + MLDSA_SIG, [8] = 92 + MLKEM_CT + MLDSA_SIG }

local proto = Proto("dybervpn", "DyberVPN Post-Quantum Handshake")
local pf = {
    type = ProtoField.uint32("dybervpn.type", "Message type", base.DEC, NAMES),
    sender = ProtoField.uint32("dybervpn.sender", "Sender index", base.HEX),
    receiver = ProtoField.uint32("dybervpn.receiver", "Receiver index", base.HEX),
    classic = ProtoField.bytes("dybervpn.classic", "Classic Noise IK message"),
    ephemeral = ProtoField.bytes("dybervpn.ephemeral", "Unencrypted ephemeral (X25519)"),
    static = ProtoField.bytes("dybervpn.encrypted_static", "Encrypted static (X25519 + tag)"),
    timestamp = ProtoField.bytes("dybervpn.encrypted_timestamp", "Encrypted timestamp (TAI64N + tag)"),
    empty = ProtoField.bytes("dybervpn.encrypted_empty", "Encrypted empty (tag)"),
    mac1 = ProtoField.bytes("dybervpn.mac1", "mac1"),
    mac2 = ProtoField.bytes("dybervpn.mac2", "mac2"),
    ek = ProtoField.bytes("dybervpn.mlkem_ek", "ML-KEM-768 encapsulation key (ephemeral, FIPS 203)"),
    ct = ProtoField.bytes("dybervpn.mlkem_ct", "ML-KEM-768 ciphertext (FIPS 203)"),
    sig = ProtoField.bytes("dybervpn.mldsa_sig", "ML-DSA-65 signature (FIPS 204)"),
}
proto.fields = pf

local function dissect(tvb, pinfo, tree)
    local len = tvb:len()
    if len < 4 then return 0 end
    local mtype = tvb(0, 4):le_uint()
    if SIZES[mtype] == nil or SIZES[mtype] ~= len then return 0 end

    pinfo.cols.protocol = "DyberVPN"
    local t = tree:add(proto, tvb(), NAMES[mtype])
    t:add_le(pf.type, tvb(0, 4))
    local info, pq_off
    if mtype == 5 or mtype == 7 then
        local c = t:add(pf.classic, tvb(0, 148)):set_text(
            "Classic Noise IK initiation, 148 bytes (MACs computed with type 1)")
        c:add_le(pf.sender, tvb(4, 4))
        c:add(pf.ephemeral, tvb(8, 32))
        c:add(pf.static, tvb(40, 48))
        c:add(pf.timestamp, tvb(88, 28))
        c:add(pf.mac1, tvb(116, 16))
        c:add(pf.mac2, tvb(132, 16))
        t:add(pf.ek, tvb(148, MLKEM_EK))
        pq_off = 148 + MLKEM_EK
        info = string.format("%s, sender=0x%08x", NAMES[mtype], tvb(4, 4):le_uint())
    else
        local c = t:add(pf.classic, tvb(0, 92)):set_text(
            "Classic Noise IK response, 92 bytes (MACs computed with type 2)")
        c:add_le(pf.sender, tvb(4, 4))
        c:add_le(pf.receiver, tvb(8, 4))
        c:add(pf.ephemeral, tvb(12, 32))
        c:add(pf.empty, tvb(44, 16))
        c:add(pf.mac1, tvb(60, 16))
        c:add(pf.mac2, tvb(76, 16))
        t:add(pf.ct, tvb(92, MLKEM_CT))
        pq_off = 92 + MLKEM_CT
        info = string.format("%s, sender=0x%08x, receiver=0x%08x", NAMES[mtype],
            tvb(4, 4):le_uint(), tvb(8, 4):le_uint())
    end
    if mtype == 7 or mtype == 8 then
        t:add(pf.sig, tvb(pq_off, MLDSA_SIG))
    end
    pinfo.cols.info = info
    return len
end

function proto.dissector(tvb, pinfo, tree)
    return dissect(tvb, pinfo, tree)
end

proto:register_heuristic("udp", function(tvb, pinfo, tree)
    return dissect(tvb, pinfo, tree) > 0
end)
