#ifndef BRAID_FFI_H
#define BRAID_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Frees any UTF-8 JSON string returned by braid_ffi_* functions.
 */
void braid_ffi_string_free(char *ptr);

/**
 * Generates a fresh Ed25519 + X25519 Braid node identity (returns JSON).
 */
char *braid_ffi_generate_identity(void);

/**
 * Offline Ed25519 verification & parsing of a `braid://pair/...` QR pairing URI (returns JSON).
 */
char *braid_ffi_parse_pairing_uri(const char *uri_utf8);

/**
 * Scans text with Braid Secret Guard before sharing across mesh memory (returns JSON).
 */
char *braid_ffi_secret_scan(const char *text_utf8);

/**
 * Sends a 102-byte L2 Wake-on-LAN magic packet on the local subnet (returns JSON).
 * Pass NULL or "" for broadcast_utf8 to default to "255.255.255.255:9".
 */
char *braid_ffi_send_wol(const char *mac_utf8, const char *broadcast_utf8);

#ifdef __cplusplus
}
#endif

#endif /* BRAID_FFI_H */
