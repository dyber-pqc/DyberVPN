//! Installs the WFP filters ([`super::wfp`]) through the Windows Filtering
//! Platform API.
//!
//! Why WFP rather than `netsh advfirewall` rules: Windows Firewall rules are
//! evaluated in the firewall's own sublayer, where an "allow" rule added by
//! the user or another program can override them, and they cannot be
//! replaced atomically. WFP filters in DyberVPN's own max-weight sublayer
//! are evaluated independently (a block there wins over any permit
//! elsewhere), all changes go through one transaction, and the filter set
//! is the same model wireguard-windows uses.
//!
//! The engine session is not dynamic, so the filters stay in place if the
//! dybervpn process crashes or is killed (fail closed) until `dybervpn down`
//! or the next change removes them. Ordinary filters disappear when the
//! Base Filtering Engine restarts (a reboot); filters marked persistent
//! (lockdown mode) are restored by BFE at boot, before any user logs on.

use super::wfp::{self, Action, Condition, Filter, Layer};
use super::{FirewallPolicy, ProtectionError};
use std::collections::HashMap;
use std::net::IpAddr;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_IN_USE, FWP_E_NOT_FOUND,
    FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// DyberVPN's WFP provider.
const PROVIDER_KEY: GUID = GUID::from_u128(0x5d3a6c1e_8f4b_4b1a_9c2e_7a1d0e9f4b21);
/// DyberVPN's WFP sublayer.
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6e4b7d2f_9a5c_4c2b_8d3f_8b2e1fa05c32);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn os_err(call: &str, rc: u32) -> ProtectionError {
    let detail = match rc {
        5 => "access denied (run as Administrator)".to_string(),
        _ => format!("error 0x{:08X}", rc),
    };
    ProtectionError::Os {
        call: call.to_string(),
        detail,
    }
}

fn check(call: &str, rc: u32) -> Result<(), ProtectionError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(os_err(call, rc))
    }
}

fn is(rc: u32, code: i32) -> bool {
    rc == code as u32
}

fn layer_key(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// LUID of the adapter called `alias`, or None if there is no such adapter
/// (e.g. the tunnel of a crashed daemon, whose adapter is already gone).
fn interface_luid(alias: &str) -> Option<u64> {
    let name = wide(alias);
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `name` is NUL-terminated and outlives the call; `luid` is a
    // valid out-pointer.
    let rc = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if rc == 0 {
        // SAFETY: every bit pattern is a valid u64.
        Some(unsafe { luid.Value })
    } else {
        None
    }
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self, ProtectionError> {
        // A non-dynamic session: objects outlive the handle and the process.
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 10_000,
            ..Default::default()
        };
        let mut handle: HANDLE = null_mut();
        // SAFETY: all pointers are valid for the duration of the call.
        let rc =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) };
        check("FwpmEngineOpen0", rc)?;
        Ok(Self(handle))
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, ProtectionError>,
    ) -> Result<T, ProtectionError> {
        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.0, 0)
        })?;
        match f(self) {
            Ok(v) => {
                // SAFETY: valid engine handle with an open transaction.
                let rc = unsafe { FwpmTransactionCommit0(self.0) };
                if rc != 0 {
                    // SAFETY: as above.
                    unsafe { FwpmTransactionAbort0(self.0) };
                    return Err(os_err("FwpmTransactionCommit0", rc));
                }
                Ok(v)
            }
            Err(e) => {
                // SAFETY: valid engine handle with an open transaction.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    fn ensure_provider_and_sublayer(&self) -> Result<(), ProtectionError> {
        let mut name = wide("DyberVPN");
        let mut desc = wide("DyberVPN kill switch, DNS leak protection and lockdown mode");
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        // SAFETY: `provider` and the strings it points to outlive the call.
        let rc = unsafe { FwpmProviderAdd0(self.0, &provider, null_mut()) };
        if rc != 0 && !is(rc, FWP_E_ALREADY_EXISTS) {
            return Err(os_err("FwpmProviderAdd0", rc));
        }

        let mut provider_key = PROVIDER_KEY;
        let mut sl_name = wide("DyberVPN network protection");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: sl_name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: as above.
        let rc = unsafe { FwpmSubLayerAdd0(self.0, &sublayer, null_mut()) };
        if rc != 0 && !is(rc, FWP_E_ALREADY_EXISTS) {
            return Err(os_err("FwpmSubLayerAdd0", rc));
        }
        Ok(())
    }

    /// Keys of every filter DyberVPN's provider owns at `layer`.
    fn our_filters(&self, layer: Layer) -> Result<Vec<GUID>, ProtectionError> {
        let mut provider_key = PROVIDER_KEY;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider_key,
            layerKey: layer_key(layer),
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: 0xFFFF_FFFF,
            ..Default::default()
        };
        let mut enum_handle: HANDLE = null_mut();
        // SAFETY: valid pointers for the duration of the call.
        let rc = unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, &mut enum_handle) };
        check("FwpmFilterCreateEnumHandle0", rc)?;

        let mut keys = Vec::new();
        let result = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count: u32 = 0;
            // SAFETY: valid handles and out-pointers.
            let rc = unsafe { FwpmFilterEnum0(self.0, enum_handle, 256, &mut entries, &mut count) };
            if rc != 0 {
                break Err(os_err("FwpmFilterEnum0", rc));
            }
            for i in 0..count as usize {
                // SAFETY: FwpmFilterEnum0 returned `count` valid pointers.
                let f = unsafe { &**entries.add(i) };
                keys.push(f.filterKey);
            }
            if !entries.is_null() {
                // SAFETY: memory allocated by FwpmFilterEnum0.
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
            }
            if count < 256 {
                break Ok(());
            }
        };
        // SAFETY: valid engine and enum handles.
        unsafe { FwpmFilterDestroyEnumHandle0(self.0, enum_handle) };
        result.map(|()| keys)
    }

    fn delete_our_filters(&self) -> Result<(), ProtectionError> {
        for layer in Layer::ALL {
            for key in self.our_filters(layer)? {
                // SAFETY: valid handle and key pointer.
                let rc = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
                if rc != 0 && !is(rc, FWP_E_FILTER_NOT_FOUND) {
                    return Err(os_err("FwpmFilterDeleteByKey0", rc));
                }
            }
        }
        Ok(())
    }

    fn delete_provider_and_sublayer(&self) -> Result<(), ProtectionError> {
        // SAFETY: valid handle and key pointers.
        let rc = unsafe { FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER_KEY) };
        if rc != 0 && !is(rc, FWP_E_SUBLAYER_NOT_FOUND) && !is(rc, FWP_E_IN_USE) {
            return Err(os_err("FwpmSubLayerDeleteByKey0", rc));
        }
        // SAFETY: as above.
        let rc = unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER_KEY) };
        if rc != 0
            && !is(rc, FWP_E_PROVIDER_NOT_FOUND)
            && !is(rc, FWP_E_IN_USE)
            && !is(rc, FWP_E_NOT_FOUND)
        {
            return Err(os_err("FwpmProviderDeleteByKey0", rc));
        }
        Ok(())
    }

    /// Add one filter. Returns false (and adds nothing) if the filter only
    /// applies to interfaces that do not exist: a permit for a missing
    /// interface is simply not needed, and dropping just the interface
    /// condition would widen the permit.
    fn add_filter(
        &self,
        filter: &Filter,
        luids: &HashMap<String, Option<u64>>,
    ) -> Result<bool, ProtectionError> {
        // Values referenced by pointer from the conditions; boxed so their
        // addresses stay put until FwpmFilterAdd0 returns.
        let mut u64s: Vec<Box<u64>> = Vec::new();
        let mut v4s: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6s: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut wanted_ifaces = 0;
        let mut found_ifaces = 0;

        for c in &filter.conditions {
            let cond = match c {
                Condition::LocalInterface(name) => {
                    wanted_ifaces += 1;
                    let Some(luid) = luids.get(name).copied().flatten() else {
                        continue;
                    };
                    found_ifaces += 1;
                    u64s.push(Box::new(luid));
                    let p: *mut u64 = &mut **u64s.last_mut().expect("just pushed");
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: p },
                        },
                    }
                }
                Condition::Loopback => FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_FLAGS,
                    matchType: FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                        },
                    },
                },
                Condition::RemoteAddress(IpAddr::V4(a), prefix) => {
                    let (addr, mask) = wfp::v4_addr_and_mask(*a, *prefix);
                    v4s.push(Box::new(FWP_V4_ADDR_AND_MASK { addr, mask }));
                    let p: *mut FWP_V4_ADDR_AND_MASK = &mut **v4s.last_mut().expect("just pushed");
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: p },
                        },
                    }
                }
                Condition::RemoteAddress(IpAddr::V6(a), prefix) => {
                    v6s.push(Box::new(FWP_V6_ADDR_AND_MASK {
                        addr: a.octets(),
                        prefixLength: (*prefix).min(128),
                    }));
                    let p: *mut FWP_V6_ADDR_AND_MASK = &mut **v6s.last_mut().expect("just pushed");
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: p },
                        },
                    }
                }
                Condition::RemotePort(port) => FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                    },
                },
                Condition::LocalPort(port) => FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                    },
                },
                Condition::Protocol(proto) => FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *proto },
                    },
                },
            };
            conds.push(cond);
        }
        if wanted_ifaces > 0 && found_ifaces == 0 {
            return Ok(false);
        }

        let mut name = wide(&filter.name);
        let mut provider_key = PROVIDER_KEY;
        let wfp_filter = FWPM_FILTER0 {
            // A zero key: BFE assigns one. Filters are found again through
            // their provider, not their key.
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: if filter.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAG_NONE
            },
            providerKey: &mut provider_key,
            layerKey: layer_key(filter.layer),
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: if conds.is_empty() {
                null_mut()
            } else {
                conds.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: match filter.action {
                    Action::Permit => FWP_ACTION_PERMIT,
                    Action::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id: u64 = 0;
        // SAFETY: `wfp_filter`, its conditions and every value they point to
        // live until after the call.
        let rc = unsafe { FwpmFilterAdd0(self.0, &wfp_filter, null_mut(), &mut id) };
        check(&format!("FwpmFilterAdd0 ({})", filter.name), rc)?;
        Ok(true)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: handle from FwpmEngineOpen0, closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

pub(super) fn apply(policy: &FirewallPolicy) -> Result<(), ProtectionError> {
    let filters = wfp::render(policy);
    let luids: HashMap<String, Option<u64>> = policy
        .interfaces()
        .into_iter()
        .map(|i| (i.to_string(), interface_luid(i)))
        .collect();
    for (name, luid) in &luids {
        if luid.is_none() {
            tracing::info!(
                "Interface {} does not exist (tunnel not running); not permitting it",
                name
            );
        }
    }

    let engine = Engine::open()?;
    engine.transaction(|e| {
        e.delete_our_filters()?;
        if filters.is_empty() {
            return e.delete_provider_and_sublayer();
        }
        e.ensure_provider_and_sublayer()?;
        for f in &filters {
            e.add_filter(f, &luids)?;
        }
        Ok(())
    })
}
