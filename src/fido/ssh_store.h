/*
 * On-board ssh-ed25519 slots for Vendor HID partition 0x12.
 * At-rest records are AES-256-GCM under a dedicated storage key (same pattern
 * as passwd_store). The plaintext is internal; 0x0105/0x0106 still use the
 * separate FIDO credential export format.
 */

#ifndef _SSH_STORE_H_
#define _SSH_STORE_H_

#include <stdbool.h>
#include <stdint.h>

#include "proto.h"

/* Slots 0xE500..0xE5FE (255). 0xE5FF holds the 32-byte storage key. */
#define SSH_FID_BASE 0xE500u
#define SSH_KEY_FID  0xE5FFu

enum {
    SSH_STORE_OK = 0,
    SSH_STORE_NOT_FOUND = 1,
    SSH_STORE_FULL = 2,
    SSH_STORE_BAD = 3,
    SSH_STORE_CRYPTO = 4,
    SSH_STORE_EXISTS = 5,
};

typedef struct {
    uint8_t user_id[SSH_USER_ID_LEN];
    uint8_t pubkey[SSH_PUBKEY_LEN];
    uint8_t rp_id[SSH_RP_ID_MAX];
    uint8_t rp_len;
    uint8_t user_name[SSH_USER_NAME_MAX];
    uint8_t user_name_len;
    uint8_t display_name[SSH_DISPLAY_MAX];
    uint8_t display_len;
} ssh_public_t;

void ssh_store_init(void);
bool ssh_store_ready(void);

/* Generates a new Ed25519 key. overwrite reuses the physical slot of user_id.
 * pubkey_out receives the raw 32-byte public key. */
int ssh_store_create(bool overwrite, const uint8_t user_id[SSH_USER_ID_LEN],
                     const uint8_t *rp_id, uint8_t rp_len, const uint8_t *user_name,
                     uint8_t user_name_len, const uint8_t *display_name, uint8_t display_len,
                     uint8_t pubkey_out[SSH_PUBKEY_LEN]);

int ssh_store_delete(const uint8_t user_id[SSH_USER_ID_LEN]);

/* Standard Ed25519 over the raw message (PURE, SHA-512 inside). */
int ssh_store_sign(const uint8_t user_id[SSH_USER_ID_LEN], const uint8_t *msg, uint16_t msg_len,
                   uint8_t sig_out[SSH_SIG_LEN]);

/* Occupied slots in physical order. SSH_STORE_NOT_FOUND means no more.
 * On OK, *slot_out is the physical slot; continue at *slot_out + 1. */
int ssh_store_next(uint16_t start_slot, uint16_t *slot_out, ssh_public_t *item);

#endif
