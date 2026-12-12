use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use braid_crypto::{NodeIdentity, PairingTicket, SecretGuard};
use braid_transport::send_wake_on_lan;
use serde_json::json;

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"interior nul byte\"}").unwrap())
        .into_raw()
}

fn c_str_to_rust(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(String::from)
}

/// Frees any UTF-8 JSON string returned by `braid_ffi_*` functions.
///
/// # Safety
/// `ptr` must have been allocated by a `braid_ffi_*` function in this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn braid_ffi_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

/// Generates a fresh Ed25519 + X25519 Braid mobile node identity and returns JSON metadata.
#[unsafe(no_mangle)]
pub extern "C" fn braid_ffi_generate_identity() -> *mut c_char {
    let id = NodeIdentity::generate();
    let payload = json!({
        "ok": true,
        "node_id": id.node_id().to_hex(),
        "short_id": id.node_id().short(),
        "public_key_hex": id.public_key_hex(),
        "x25519_public_hex": id.x25519_public_hex(),
    });
    to_c_string(payload.to_string())
}

/// Verifies and parses a `braid://pair/...` QR pairing URI offline via Ed25519 signature check.
///
/// # Safety
/// `uri_utf8` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn braid_ffi_parse_pairing_uri(uri_utf8: *const c_char) -> *mut c_char {
    let Some(uri) = c_str_to_rust(uri_utf8) else {
        return to_c_string(json!({ "ok": false, "error": "null or invalid UTF-8 URI" }).to_string());
    };
    match PairingTicket::from_uri(&uri) {
        Ok(ticket) => to_c_string(json!({ "ok": true, "ticket": ticket }).to_string()),
        Err(e) => to_c_string(json!({ "ok": false, "error": e.to_string() }).to_string()),
    }
}

/// Screens a string with Braid's Secret Guard before writing to shared memory from mobile.
///
/// # Safety
/// `text_utf8` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn braid_ffi_secret_scan(text_utf8: *const c_char) -> *mut c_char {
    let Some(text) = c_str_to_rust(text_utf8) else {
        return to_c_string(json!({ "ok": false, "error": "null text" }).to_string());
    };
    let findings = SecretGuard::scan(&text);
    let list: Vec<_> = findings
        .iter()
        .map(|f| json!({ "rule": f.rule, "snippet": f.snippet }))
        .collect();
    to_c_string(
        json!({
            "ok": true,
            "clean": findings.is_empty(),
            "findings": list,
        })
        .to_string(),
    )
}

/// Sends a local L2 Wake-on-LAN magic packet from Android / iOS on the home Wi-Fi subnet.
///
/// # Safety
/// `mac_utf8` must be a valid NUL-terminated MAC string (`AA:BB:CC:DD:EE:FF`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn braid_ffi_send_wol(
    mac_utf8: *const c_char,
    broadcast_utf8: *const c_char,
) -> *mut c_char {
    let Some(mac) = c_str_to_rust(mac_utf8) else {
        return to_c_string(json!({ "ok": false, "error": "null MAC address" }).to_string());
    };
    let bcast = c_str_to_rust(broadcast_utf8).filter(|s| !s.is_empty());
    match send_wake_on_lan(&mac, bcast.as_deref()) {
        Ok(detail) => to_c_string(json!({ "ok": true, "detail": detail }).to_string()),
        Err(e) => to_c_string(json!({ "ok": false, "error": e.to_string() }).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_proto::TrustTier;

    #[test]
    fn ffi_identity_pairing_and_secret_scan_roundtrip() {
        let id_ptr = braid_ffi_generate_identity();
        let id_str = unsafe { CStr::from_ptr(id_ptr) }.to_str().unwrap().to_string();
        unsafe { braid_ffi_string_free(id_ptr) };
        let parsed: serde_json::Value = serde_json::from_str(&id_str).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["node_id"].as_str().unwrap().len(), 64);

        // Pairing URI verification through C ABI
        let issuer = NodeIdentity::generate();
        let ticket = PairingTicket::issue(
            &issuer,
            "home-mac",
            "home",
            vec!["192.0.2.10:7421".into()],
            None,
            TrustTier::Owner,
            600,
        )
        .unwrap();
        let uri_c = CString::new(ticket.to_uri().unwrap()).unwrap();
        let res_ptr = unsafe { braid_ffi_parse_pairing_uri(uri_c.as_ptr()) };
        let res_str = unsafe { CStr::from_ptr(res_ptr) }.to_str().unwrap().to_string();
        unsafe { braid_ffi_string_free(res_ptr) };
        let res_json: serde_json::Value = serde_json::from_str(&res_str).unwrap();
        assert_eq!(res_json["ok"], true);
        assert_eq!(res_json["ticket"]["issuer_name"], "home-mac");

        // Secret guard through C ABI
        let secret_c = CString::new(format!("sk-proj-{}", "TEST".repeat(9))).unwrap();
        let scan_ptr = unsafe { braid_ffi_secret_scan(secret_c.as_ptr()) };
        let scan_str = unsafe { CStr::from_ptr(scan_ptr) }.to_str().unwrap().to_string();
        unsafe { braid_ffi_string_free(scan_ptr) };
        let scan_json: serde_json::Value = serde_json::from_str(&scan_str).unwrap();
        assert_eq!(scan_json["clean"], false);
    }
}
