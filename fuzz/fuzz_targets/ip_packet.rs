//! Inner IP packet inspection on decrypted (peer-controlled) data:
//! `policy::inspect_packet` (IPv4 IHL / fragments / AH, the IPv6
//! extension-header walk, L4 ports) and `Tunn::dst_address`, which the
//! daemon and the Broker use for routing, anti-spoofing and policy.
//!
//! Oracle: both agree on the destination address, a port is only reported
//! for port-carrying protocols, and the input is not changed.

#![no_main]

use boringtun::noise::Tunn;
use dybervpn_tunnel::policy::inspect_packet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let copy = data.to_vec();
    let inspected = inspect_packet(data);
    let dst = Tunn::dst_address(data);
    if let Some((src_ip, dst_ip, port, proto)) = inspected {
        assert_eq!(dst, Some(dst_ip), "inspect_packet and dst_address disagree");
        assert_eq!(src_ip.is_ipv4(), dst_ip.is_ipv4());
        if port.is_some() {
            assert!(
                matches!(proto, 6 | 17 | 33 | 132 | 136),
                "port reported for protocol {}",
                proto
            );
        }
    }
    assert_eq!(copy, data);
});
