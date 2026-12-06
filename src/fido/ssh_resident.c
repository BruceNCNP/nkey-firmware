/*
 * Vendor HID SSH commands read and write FIDO2 resident credentials (rpId "ssh:").
 * Dispatch is not re-entrant. index_store is not touched here.
 */

#include "ssh_resident.h"

#include "credential.h"
#include "ctap2_cbor.h"
#include "fido.h"
#include "fido_vault.h"
#include "files.h"
#include "flash.h"
#include "index_store.h"
#include "picokeys.h"
#include "random.h"

#include "mbedtls/constant_time.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#ifdef MBEDTLS_EDDSA_C
#include "mbedtls/eddsa.h"
#endif

#include <string.h>

#define SSH_RP_LEN 4u

static const uint8_t ssh_rp_id[SSH_RP_LEN] = { 's', 's', 'h', ':' };

/* Create is not re-entrant. Keeping the CBOR buffer off the USB core stack. */
static uint8_t ssh_meta[VAULT_CREDENTIAL_METADATA_MAX];

static void note_detail(int *detail, int code) {
    if (detail != NULL) {
        *detail = code;
    }
}

/* mbedtls errors are more negative than the PICOKEYS_* range. */
static int classify_import(int rc) {
    if (rc == PICOKEYS_ERR_MEMORY_FATAL) {
        return SSH_RES_FULL;
    }
    if (rc == PICOKEYS_WRONG_DATA || rc == PICOKEYS_ERR_NULL_PARAM || rc == PICOKEYS_WRONG_LENGTH) {
        return SSH_RES_BAD_PARAM;
    }
    if (rc < PICOKEYS_ERR_STALE_HANDLE) {
        return SSH_RES_CRYPTO;
    }
    return SSH_RES_STORAGE;
}

static int ssh_rp_hash(uint8_t out[32]) {
    return mbedtls_sha256(ssh_rp_id, SSH_RP_LEN, out, 0) == 0 ? 0 : -1;
}

static bool user_match(const CborByteString *uid, const uint8_t want[SSH_USER_ID_LEN]) {
    uint8_t padded[SSH_USER_ID_LEN];
    size_t n;
    if (uid == NULL || !uid->present || uid->data == NULL || uid->len == 0u || uid->len > SSH_USER_ID_LEN) {
        return false;
    }
    memset(padded, 0, sizeof(padded));
    n = uid->len;
    memcpy(padded, uid->data, n);
    return memcmp(padded, want, SSH_USER_ID_LEN) == 0;
}

static bool is_ssh_rp(const Credential *cred) {
    return cred->rpId.present && cred->rpId.len == SSH_RP_LEN &&
           memcmp(cred->rpId.data, ssh_rp_id, SSH_RP_LEN) == 0;
}

/* 0 = ssh: resident loaded, 1 = skip, -1 = read error (cred freed). */
static int load_ssh_slot(uint16_t slot, Credential *cred, file_t **ef_out) {
    file_t *ef = file_search((uint16_t)(EF_CRED + slot));
    uint8_t stored[32];
    uint8_t expect[32];
    int loaded;
    *ef_out = NULL;
    memset(cred, 0, sizeof(*cred));
    if (!file_has_data(ef)) {
        return 1;
    }
    if (ssh_rp_hash(expect) != 0) {
        return -1;
    }
    if (credential_resident_rp_id_hash(ef, stored) != PICOKEYS_OK ||
        mbedtls_ct_memcmp(stored, expect, sizeof(stored)) != 0) {
        return 1;
    }
    loaded = credential_load_resident(ef, expect, cred);
    if (loaded != 0) {
        credential_free(cred);
        return -1;
    }
    if (!is_ssh_rp(cred)) {
        credential_free(cred);
        return 1;
    }
    *ef_out = ef;
    return 0;
}

static int find_user(const uint8_t user_id[SSH_USER_ID_LEN], file_t **ef_out, Credential *cred_out) {
    int matches = 0;
    memset(cred_out, 0, sizeof(*cred_out));
    *ef_out = NULL;
    for (uint16_t slot = 0; slot < MAX_RESIDENT_CREDENTIALS; slot++) {
        Credential cred;
        file_t *ef = NULL;
        int rc = load_ssh_slot(slot, &cred, &ef);
        if (rc == 1) {
            continue;
        }
        if (rc != 0) {
            if (matches > 0) {
                credential_free(cred_out);
                *ef_out = NULL;
            }
            return SSH_RES_STORAGE;
        }
        if (!user_match(&cred.userId, user_id)) {
            credential_free(&cred);
            continue;
        }
        matches++;
        if (matches == 1) {
            *cred_out = cred;
            *ef_out = ef;
            continue;
        }
        credential_free(&cred);
        credential_free(cred_out);
        *ef_out = NULL;
        return SSH_RES_AMBIGUOUS;
    }
    if (matches == 0) {
        return SSH_RES_NOT_FOUND;
    }
    return SSH_RES_OK;
}

static void commit_cred(void) {
    dev_state_update(DEV_STATE_CRED_STATE);
    flash_commit();
    index_sync_arm();
}

static int pubkey_of(const Credential *cred, uint8_t pub[SSH_PUBKEY_LEN]) {
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t olen = 0;
    int ret;
    if (!cred->privateKey.present || cred->privateKey.data == NULL || cred->privateKey.len == 0u) {
        return -1;
    }
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_ED25519, &key, cred->privateKey.data, cred->privateKey.len);
    if (ret == 0) {
        ret = mbedtls_ecp_keypair_calc_public(&key, random_fill_iterator, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q),
                                              MBEDTLS_ECP_PF_COMPRESSED, &olen, pub, SSH_PUBKEY_LEN);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_PUBKEY_LEN) {
        return -1;
    }
    return 0;
#else
    (void)cred;
    (void)pub;
    return -1;
#endif
}

static int fill_public(const Credential *cred, ssh_public_t *item) {
    memset(item, 0, sizeof(*item));
    if (!cred->userId.present || cred->userId.len == 0u || cred->userId.len > SSH_USER_ID_LEN) {
        return SSH_RES_STORAGE;
    }
    memcpy(item->user_id, cred->userId.data, cred->userId.len);
    if (!is_ssh_rp(cred)) {
        return SSH_RES_STORAGE;
    }
    memcpy(item->rp_id, ssh_rp_id, SSH_RP_LEN);
    item->rp_len = SSH_RP_LEN;
    if (cred->userName.present && cred->userName.len > 0u) {
        if (cred->userName.len > SSH_USER_NAME_MAX) {
            return SSH_RES_BAD_PARAM;
        }
        memcpy(item->user_name, cred->userName.data, cred->userName.len);
        item->user_name_len = (uint8_t)cred->userName.len;
    }
    if (cred->userDisplayName.present && cred->userDisplayName.len > 0u) {
        if (cred->userDisplayName.len > SSH_DISPLAY_MAX) {
            return SSH_RES_BAD_PARAM;
        }
        memcpy(item->display_name, cred->userDisplayName.data, cred->userDisplayName.len);
        item->display_len = (uint8_t)cred->userDisplayName.len;
    }
    if (pubkey_of(cred, item->pubkey) != 0) {
        return SSH_RES_CRYPTO;
    }
    return SSH_RES_OK;
}

static int gen_ed25519(uint8_t seed[SSH_PUBKEY_LEN], uint8_t pub[SSH_PUBKEY_LEN]) {
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t slen = 0;
    size_t olen = 0;
    int ret;
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_ED25519, &key, random_fill_iterator, NULL);
    if (ret == 0) {
        ret = mbedtls_ecp_write_key_ext(&key, &slen, seed, SSH_PUBKEY_LEN);
    }
    if (ret == 0 && slen != SSH_PUBKEY_LEN) {
        ret = -1;
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q),
                                              MBEDTLS_ECP_PF_COMPRESSED, &olen, pub, SSH_PUBKEY_LEN);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_PUBKEY_LEN) {
        mbedtls_platform_zeroize(seed, SSH_PUBKEY_LEN);
        return -1;
    }
    return 0;
#else
    (void)seed;
    (void)pub;
    return -1;
#endif
}

static bool rp_is_ssh(const uint8_t *rp_id, uint8_t rp_len) {
    return rp_id != NULL && rp_len == SSH_RP_LEN && memcmp(rp_id, ssh_rp_id, SSH_RP_LEN) == 0;
}

/* Vendor HID never SELECTs the FIDO applet. Bind and, if needed, create the
 * device seed once. A later SELECT already set ef_keydev, so this does not
 * clear an open FIDO PIN session. */
static void ssh_ensure_fido(void) {
    if (ef_keydev == NULL) {
        init_fido();
    }
}

int ssh_resident_create(bool overwrite, const uint8_t user_id[SSH_USER_ID_LEN],
                        const uint8_t *rp_id, uint8_t rp_len, const uint8_t *user_name,
                        uint8_t user_name_len, const uint8_t *display_name, uint8_t display_len,
                        uint8_t pubkey_out[SSH_PUBKEY_LEN], int *detail) {
    Credential existing;
    file_t *existing_ef = NULL;
    uint8_t seed[SSH_PUBKEY_LEN];
    uint8_t pub[SSH_PUBKEY_LEN];
    uint8_t resident[CRED_RESIDENT_LEN];
    uint8_t rp_hash[32];
    uint8_t cred_hash[32];
    uint8_t devkey[32];
    size_t meta_len = 0;
    Credential draft;
    credential_import_record_t rec;
    int found;
    int imported;
    int key_rc;
    note_detail(detail, 0);
    if (user_id == NULL || pubkey_out == NULL || user_name_len > SSH_USER_NAME_MAX ||
        display_len > SSH_DISPLAY_MAX || (user_name_len > 0u && user_name == NULL) ||
        (display_len > 0u && display_name == NULL) || !rp_is_ssh(rp_id, rp_len)) {
        return SSH_RES_BAD_PARAM;
    }
    ssh_ensure_fido();
    key_rc = load_keydev(devkey);
    mbedtls_platform_zeroize(devkey, sizeof(devkey));
    if (key_rc == 0x6D || key_rc == 0x6F) {
        note_detail(detail, key_rc);
        return SSH_RES_LOCKED;
    }
    if (key_rc != 0) {
        note_detail(detail, key_rc);
        return SSH_RES_CRYPTO;
    }
    found = find_user(user_id, &existing_ef, &existing);
    if (found == SSH_RES_OK) {
        credential_free(&existing);
        if (!overwrite) {
            return SSH_RES_EXISTS;
        }
        if (credential_resident_delete(existing_ef) != PICOKEYS_OK) {
            return SSH_RES_STORAGE;
        }
        commit_cred();
    } else if (found != SSH_RES_NOT_FOUND) {
        return found;
    }
    if (gen_ed25519(seed, pub) != 0) {
        mbedtls_platform_zeroize(seed, sizeof(seed));
        return SSH_RES_CRYPTO;
    }
    if (random_fill_buffer(BYTE_ARRAY(resident, sizeof(resident))) != 0) {
        mbedtls_platform_zeroize(seed, sizeof(seed));
        return SSH_RES_CRYPTO;
    }
    memcpy(resident + 4, CRED_PROTO_26_S, CRED_PROTO_RESIDENT_LEN);
    resident[4 + CRED_PROTO_RESIDENT_LEN] = 0x00;
    resident[4 + CRED_PROTO_RESIDENT_LEN + 1] = 0x00;
    if (ssh_rp_hash(rp_hash) != 0 ||
        mbedtls_sha256(resident, sizeof(resident), cred_hash, 0) != 0) {
        mbedtls_platform_zeroize(seed, sizeof(seed));
        mbedtls_platform_zeroize(resident, sizeof(resident));
        return SSH_RES_CRYPTO;
    }
    memset(&draft, 0, sizeof(draft));
    draft.rpId.data = (char *)ssh_rp_id;
    draft.rpId.len = SSH_RP_LEN;
    draft.rpId.present = true;
    draft.rpId.nofree = true;
    draft.userId.data = (uint8_t *)user_id;
    draft.userId.len = SSH_USER_ID_LEN;
    draft.userId.present = true;
    draft.userId.nofree = true;
    if (user_name_len > 0u) {
        draft.userName.data = (char *)user_name;
        draft.userName.len = user_name_len;
        draft.userName.present = true;
        draft.userName.nofree = true;
    }
    if (display_len > 0u) {
        draft.userDisplayName.data = (char *)display_name;
        draft.userDisplayName.len = display_len;
        draft.userDisplayName.present = true;
        draft.userDisplayName.nofree = true;
    }
    draft.alg = FIDO2_ALG_EDDSA;
    draft.curve = FIDO2_CURVE_ED25519;
    draft.use_sign_count = pfalse;
    draft.opts.rk = ptrue;
    draft.opts.present = true;
    draft.residentId.data = resident;
    draft.residentId.len = sizeof(resident);
    draft.residentId.present = true;
    draft.residentId.nofree = true;
    imported = vault_encode_credential_metadata(&draft, rp_hash, ssh_meta, sizeof(ssh_meta), &meta_len);
    if (imported != PICOKEYS_OK || meta_len == 0u) {
        if (imported == PICOKEYS_OK) {
            imported = PICOKEYS_ERR_NO_MEMORY;
        }
        note_detail(detail, imported);
        mbedtls_platform_zeroize(seed, sizeof(seed));
        mbedtls_platform_zeroize(resident, sizeof(resident));
        mbedtls_platform_zeroize(ssh_meta, sizeof(ssh_meta));
        return classify_import(imported);
    }
    memset(&rec, 0, sizeof(rec));
    rec.credential_id = resident;
    rec.credential_id_len = sizeof(resident);
    rec.private_key = seed;
    rec.private_key_len = sizeof(seed);
    rec.rp_id = ssh_rp_id;
    rec.rp_id_len = SSH_RP_LEN;
    rec.metadata = ssh_meta;
    rec.metadata_len = meta_len;
    rec.requested_id = resident;
    rec.requested_id_len = sizeof(resident);
    rec.credential_hash = cred_hash;
    imported = credential_import(&rec);
    mbedtls_platform_zeroize(seed, sizeof(seed));
    mbedtls_platform_zeroize(resident, sizeof(resident));
    mbedtls_platform_zeroize(ssh_meta, sizeof(ssh_meta));
    mbedtls_platform_zeroize(cred_hash, sizeof(cred_hash));
    if (imported != PICOKEYS_OK) {
        note_detail(detail, imported);
        return classify_import(imported);
    }
    memcpy(pubkey_out, pub, SSH_PUBKEY_LEN);
    index_sync_arm();
    return SSH_RES_OK;
}

int ssh_resident_delete(const uint8_t user_id[SSH_USER_ID_LEN]) {
    Credential cred;
    file_t *ef = NULL;
    int found;
    if (user_id == NULL) {
        return SSH_RES_BAD_PARAM;
    }
    ssh_ensure_fido();
    found = find_user(user_id, &ef, &cred);
    if (found != SSH_RES_OK) {
        return found;
    }
    credential_free(&cred);
    if (credential_resident_delete(ef) != PICOKEYS_OK) {
        return SSH_RES_STORAGE;
    }
    commit_cred();
    return SSH_RES_OK;
}

int ssh_resident_sign(const uint8_t user_id[SSH_USER_ID_LEN], const uint8_t *msg, uint16_t msg_len,
                      uint8_t sig_out[SSH_SIG_LEN]) {
    Credential cred;
    file_t *ef = NULL;
    int found;
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t olen = 0;
    int ret;
#endif
    if (user_id == NULL || msg == NULL || sig_out == NULL || msg_len == 0u || msg_len > SSH_CHALLENGE_MAX) {
        return SSH_RES_BAD_PARAM;
    }
    ssh_ensure_fido();
    found = find_user(user_id, &ef, &cred);
    (void)ef;
    if (found != SSH_RES_OK) {
        return found;
    }
#ifdef MBEDTLS_EDDSA_C
    if (!cred.privateKey.present || cred.privateKey.data == NULL || cred.privateKey.len == 0u) {
        credential_free(&cred);
        return SSH_RES_CRYPTO;
    }
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_ED25519, &key, cred.privateKey.data, cred.privateKey.len);
    credential_free(&cred);
    if (ret == 0) {
        ret = mbedtls_eddsa_write_signature(&key, msg, msg_len, sig_out, SSH_SIG_LEN, &olen,
                                             MBEDTLS_EDDSA_PURE, NULL, 0, random_fill_iterator, NULL);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_SIG_LEN) {
        mbedtls_platform_zeroize(sig_out, SSH_SIG_LEN);
        return SSH_RES_CRYPTO;
    }
    return SSH_RES_OK;
#else
    credential_free(&cred);
    (void)msg;
    (void)msg_len;
    return SSH_RES_CRYPTO;
#endif
}

int ssh_resident_next(uint16_t start_slot, uint16_t *slot_out, ssh_public_t *item) {
    if (slot_out == NULL || item == NULL) {
        return SSH_RES_BAD_PARAM;
    }
    ssh_ensure_fido();
    for (uint16_t slot = start_slot; slot < MAX_RESIDENT_CREDENTIALS; slot++) {
        Credential cred;
        file_t *ef = NULL;
        int loaded = load_ssh_slot(slot, &cred, &ef);
        int filled;
        (void)ef;
        if (loaded == 1) {
            continue;
        }
        if (loaded != 0) {
            return SSH_RES_STORAGE;
        }
        filled = fill_public(&cred, item);
        credential_free(&cred);
        if (filled != SSH_RES_OK) {
            return filled;
        }
        *slot_out = slot;
        return SSH_RES_OK;
    }
    return SSH_RES_NOT_FOUND;
}
