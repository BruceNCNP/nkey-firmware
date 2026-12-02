/*
 * Vendor HID channel crypto: AES-128-GCM + ECDH-P256 + HKDF-SHA256.
 * Spec: custom_vendor_hid.frame.md / custom_vendor_hid.proto.md
 */

#ifndef NKEY_VENDOR_HID_CHAN_CRYPTO_H
#define NKEY_VENDOR_HID_CHAN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHAN_KEY_LEN        16u
#define CHAN_GCM_NONCE_LEN  12u
#define CHAN_GCM_TAG_LEN    16u
#define CHAN_GCM_OVERHEAD   28u
#define CHAN_CONFIRM_AAD    "nkey-chan-confirm"

void chan_sec_clear(void);
void chan_sec_set_key(const uint8_t key[CHAN_KEY_LEN]);
bool chan_sec_established(void);
uint32_t chan_sec_key_id(void); /* SHA-256(key)[0..4] BE; 0 if unset */

/* Build AAD = CID(4 BE) || BCNT(2 BE). */
void chan_aad(uint8_t out[6], uint32_t cid, uint16_t bcnt);

/* Encrypt PLAIN → Nonce||CT||Tag. Returns wire length or 0 on error. */
uint16_t chan_encrypt(uint32_t cid, const uint8_t *plain, uint16_t plain_len,
                      uint8_t *wire_out, uint16_t wire_cap);

/* Decrypt wire → PLAIN. Returns plain length or 0 on error. */
uint16_t chan_decrypt(uint32_t cid, const uint8_t *wire, uint16_t wire_len,
                      uint8_t *plain_out, uint16_t plain_cap);

/* key_verify_tag: empty PT, aad=CHAN_CONFIRM_AAD, nonce=0. */
bool chan_key_verify_tag(const uint8_t key[CHAN_KEY_LEN], uint8_t tag_out[CHAN_GCM_TAG_LEN]);
bool chan_key_verify_tag_check(const uint8_t key[CHAN_KEY_LEN], const uint8_t tag[CHAN_GCM_TAG_LEN]);

/*
 * Activate the pending CHAN_EXCHANGE key when `tag` matches key_verify_tag.
 * On mismatch the pending slot is wiped and the active key is left unchanged.
 * Returns 0 on commit, -1 if there is no pending key or the tag does not match.
 */
int chan_sec_commit_pending(const uint8_t tag[CHAN_GCM_TAG_LEN]);

/*
 * CHAN_EXCHANGE device side:
 *   host_pub 65B uncompressed, host_nonce 16B
 *   stages chan_key in the pending slot (active key is not replaced)
 *   fills resp_body 97B (dev_pub||dev_nonce||tag)
 * Returns 0 on success, -1 crypto/param error.
 * The host must echo key_verify_tag via chan_sec_commit_pending before the key is active.
 */
int chan_exchange_device(const uint8_t host_pub[65], const uint8_t host_nonce[16],
                         uint8_t resp_body[97]);

#ifdef __cplusplus
}
#endif

#endif /* NKEY_VENDOR_HID_CHAN_CRYPTO_H */
