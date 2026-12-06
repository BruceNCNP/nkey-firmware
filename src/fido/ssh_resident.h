/*
 * SSH partition (0x12) backed by FIDO2 resident credentials with rpId "ssh:".
 * Username, host, and alias stay in index_store. This module does not write it.
 */

#ifndef _SSH_RESIDENT_H_
#define _SSH_RESIDENT_H_

#include <stdint.h>

#include "proto.h"

enum {
    SSH_RES_OK = 0,
    SSH_RES_NOT_FOUND = 1,
    SSH_RES_FULL = 2,
    SSH_RES_STORAGE = 3,
    SSH_RES_CRYPTO = 4,
    SSH_RES_EXISTS = 5,
    SSH_RES_BAD_PARAM = 6,
    SSH_RES_AMBIGUOUS = 7,
    /* Device seed is PIN-wrapped and this session has not unlocked it. */
    SSH_RES_LOCKED = 8,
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

/* rp_id must be exactly "ssh:". overwrite replaces the resident with that user_id.
 * On failure, *detail receives the underlying code when one exists, otherwise 0. */
int ssh_resident_create(bool overwrite, const uint8_t user_id[SSH_USER_ID_LEN],
                        const uint8_t *rp_id, uint8_t rp_len, const uint8_t *user_name,
                        uint8_t user_name_len, const uint8_t *display_name, uint8_t display_len,
                        uint8_t pubkey_out[SSH_PUBKEY_LEN], int *detail);

int ssh_resident_delete(const uint8_t user_id[SSH_USER_ID_LEN]);

/* Ed25519 over the raw message. Does not bump the FIDO sign counter. */
int ssh_resident_sign(const uint8_t user_id[SSH_USER_ID_LEN], const uint8_t *msg, uint16_t msg_len,
                      uint8_t sig_out[SSH_SIG_LEN]);

/* Occupied ssh: residents in slot order. SSH_RES_NOT_FOUND means no more.
 * On OK, *slot_out is the resident slot; continue at *slot_out + 1. */
int ssh_resident_next(uint16_t start_slot, uint16_t *slot_out, ssh_public_t *item);

#endif
