/*
 * RECORD_IMPORT / RECORD_EXPORT.
 * Maintenance window only: no button fallback, no batch-auth window.
 * Responses are encrypted by the caller.
 */

#include "record_xfer.h"
#include "proto.h"
#include "maintenance.h"
#include "index_store.h"
#include "passwd_store.h"
#include "credential.h"
#include "files.h"
#include "fido.h"
#include "fido_vault.h"
#include "ctap2_cbor.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"

#include <string.h>

#define REC_BODY_MAX 4096u
#define SSH_ID_MAX 256u
#define SSH_RP_MAX 128u
#define SSH_META_MAX VAULT_CREDENTIAL_METADATA_MAX
#define SSH_PRIV_MAX CREDENTIAL_PRIVATE_KEY_MAX

static uint8_t g_body[REC_BODY_MAX];

static nkey_record_result_t result_of(uint8_t status, const void *body, uint16_t len) {
    nkey_record_result_t out;
    out.status = status;
    out.body = (const uint8_t *)body;
    out.body_len = len;
    return out;
}

static nkey_record_result_t fail(uint8_t status, const char *msg) {
    return result_of(status, msg, (uint16_t)strlen(msg));
}

static bool sha256_of(const uint8_t *data, uint16_t len, uint8_t out[32]) {
    return mbedtls_sha256(data, len, out, 0) == 0;
}

static bool type_supported(uint8_t type) {
    return type == NKEY_REC_TYPE_INDEX || type == NKEY_REC_TYPE_PASSWD || type == NKEY_REC_TYPE_SSH;
}

static int pack_record(uint8_t type, const uint8_t *data, uint16_t data_len) {
    uint32_t total = 35u + (uint32_t)data_len;
    uint8_t dig[32];
    if (total > REC_BODY_MAX || (type == NKEY_REC_TYPE_INDEX && data_len > INDEX_LIST_ENTRY_MAX)) {
        return -1;
    }
    if (type == NKEY_REC_TYPE_INDEX && data_len > INDEX_LIST_ENTRY_MAX) {
        return -1;
    }
    if (!sha256_of(data, data_len, dig)) {
        return -1;
    }
    g_body[0] = type;
    g_body[1] = (uint8_t)(total >> 8);
    g_body[2] = (uint8_t)total;
    memcpy(g_body + 3, dig, 32);
    if (data_len > 0u && data != NULL) {
        memcpy(g_body + NKEY_REC_HEAD, data, data_len);
    }
    return (int)total;
}

static bool index_type_ok(uint8_t wire) {
    return wire == INDEX_TYPE_SSH || wire == INDEX_TYPE_PASSWD;
}

static int parse_index_data(const uint8_t *data, uint16_t len, uint8_t *entry_type, uint8_t *flags,
                            const uint8_t **rid, const uint8_t **tlv, uint16_t *tlv_len) {
    uint16_t stored;
    if (data == NULL || len < 36u || len > INDEX_LIST_ENTRY_MAX) {
        return -1;
    }
    stored = (uint16_t)(((uint16_t)data[34] << 8) | data[35]);
    if ((uint16_t)(36u + stored) != len) {
        return -1;
    }
    if (!index_type_ok(data[0]) || data[1] != 0x00u) {
        return -1;
    }
    if (stored > 0u && !index_store_tlv_ok(data + 36, stored)) {
        return -1;
    }
    *entry_type = data[0];
    *flags = data[1];
    *rid = data + 2;
    *tlv = data + 36;
    *tlv_len = stored;
    (void)flags;
    return 0;
}

static uint8_t import_index(const uint8_t *data, uint16_t len) {
    uint8_t entry_type = 0;
    uint8_t flags = 0;
    const uint8_t *rid = NULL;
    const uint8_t *tlv = NULL;
    uint16_t tlv_len = 0;
    int rc;
    if (parse_index_data(data, len, &entry_type, &flags, &rid, &tlv, &tlv_len) != 0) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    rc = index_store_put(entry_type, rid, tlv, tlv_len);
    if (rc == INDEX_STORE_OK) {
        return NKEY_STATUS_OK;
    }
    if (rc == INDEX_STORE_FULL || rc == INDEX_STORE_BAD) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return NKEY_STATUS_ERR_BAD_PARAM;
}

static uint8_t export_index(const uint8_t rid[INDEX_RECORD_ID_LEN]) {
    uint16_t slot = 0;
    uint16_t matches = 0;
    index_rec_t hit;
    memset(&hit, 0, sizeof(hit));
    while (index_store_next(slot, &slot, &hit, NULL, NULL)) {
        if (memcmp(hit.record_id, rid, INDEX_RECORD_ID_LEN) == 0) {
            matches++;
            if (matches > 1u) {
                return NKEY_STATUS_ERR_BAD_PARAM;
            }
        }
        slot = (uint16_t)(slot + 1u);
    }
    if (matches != 1u) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    /* Second pass copies the single match. index_store_next invalidates pointers. */
    slot = 0;
    matches = 0;
    while (index_store_next(slot, &slot, &hit, NULL, NULL)) {
        if (memcmp(hit.record_id, rid, INDEX_RECORD_ID_LEN) == 0) {
            uint16_t data_len = (uint16_t)(36u + hit.tlv_len);
            uint8_t tmp[INDEX_LIST_ENTRY_MAX];
            int packed;
            if (data_len > INDEX_LIST_ENTRY_MAX || hit.tlv_len > INDEX_LIST_ENTRY_MAX - 36u) {
                return NKEY_STATUS_ERR_BAD_PARAM;
            }
            tmp[0] = hit.entry_type;
            tmp[1] = hit.flags;
            memcpy(tmp + 2, hit.record_id, INDEX_RECORD_ID_LEN);
            tmp[34] = (uint8_t)(hit.tlv_len >> 8);
            tmp[35] = (uint8_t)hit.tlv_len;
            if (hit.tlv_len > 0u && hit.tlv != NULL) {
                memcpy(tmp + 36, hit.tlv, hit.tlv_len);
            }
            packed = pack_record(NKEY_REC_TYPE_INDEX, tmp, data_len);
            if (packed < 0) {
                return NKEY_STATUS_ERR_INTERNAL;
            }
            g_body[0] = NKEY_REC_TYPE_INDEX;
            return NKEY_STATUS_OK;
        }
        slot = (uint16_t)(slot + 1u);
        (void)matches;
    }
    return NKEY_STATUS_ERR_STORAGE;
}

typedef struct {
    const uint8_t *id;
    const uint8_t *name;
    uint8_t name_len;
    const uint8_t *display;
    uint8_t display_len;
    const uint8_t *password;
    uint8_t password_len;
} rec_pw_t;

static int parse_passwd_tlv(const uint8_t *plain, uint16_t len, rec_pw_t *out) {
    uint16_t pos = 0;
    memset(out, 0, sizeof(*out));
    for (uint8_t tag = 0x01; tag <= 0x04; tag++) {
        uint8_t field_len;
        const uint8_t *value;
        if ((uint16_t)(pos + 2u) > len || plain[pos] != tag) {
            return -1;
        }
        field_len = plain[pos + 1];
        pos = (uint16_t)(pos + 2u);
        if ((uint16_t)(pos + field_len) > len) {
            return -1;
        }
        value = plain + pos;
        if (tag == 0x01u) {
            if (field_len != 8u) {
                return -1;
            }
            out->id = value;
        } else if (tag == 0x02u || tag == 0x03u) {
            if ((tag == 0x02u && field_len > PASSWD_NAME_MAX) ||
                (tag == 0x03u && field_len > PASSWD_DISPLAY_MAX)) {
                return -1;
            }
            for (uint8_t i = 0; i < field_len; i++) {
                if (value[i] <= 0x1fu) {
                    return -1;
                }
            }
            if (tag == 0x02u) {
                out->name = value;
                out->name_len = field_len;
            } else {
                out->display = value;
                out->display_len = field_len;
            }
        } else {
            if (field_len < 1u || field_len > 254u) {
                return -1;
            }
            for (uint8_t i = 0; i < field_len; i++) {
                if (value[i] >= 0x80u) {
                    return -1;
                }
            }
            out->password = value;
            out->password_len = field_len;
        }
        pos = (uint16_t)(pos + field_len);
    }
    if (pos != len || out->id == NULL || out->password == NULL) {
        return -1;
    }
    return 0;
}

static int find_passwd_slot(const uint8_t ident[8], uint16_t *slot_out, bool *found) {
    uint16_t max = passwd_store_slot_max();
    uint16_t empty = max;
    *found = false;
    for (uint16_t slot = 0; slot < max; slot++) {
        uint8_t plain[PASSWD_PLAIN_MAX];
        uint16_t plain_len = 0;
        rec_pw_t fields;
        if (!passwd_store_exists(slot)) {
            if (empty == max) {
                empty = slot;
            }
            continue;
        }
        if (passwd_store_get(slot, plain, sizeof(plain), &plain_len) != PASSWD_STORE_OK) {
            memset(plain, 0, sizeof(plain));
            return -1;
        }
        if (parse_passwd_tlv(plain, plain_len, &fields) == 0 && memcmp(fields.id, ident, 8) == 0) {
            memset(plain, 0, sizeof(plain));
            *slot_out = slot;
            *found = true;
            return 0;
        }
        memset(plain, 0, sizeof(plain));
    }
    if (empty == max) {
        return 1;
    }
    *slot_out = empty;
    return 0;
}

static uint8_t import_passwd(const uint8_t *data, uint16_t len) {
    rec_pw_t fields;
    uint16_t slot = 0;
    bool found = false;
    int locate;
    int rc;
    if (len == 0u || len > PASSWD_PLAIN_MAX || parse_passwd_tlv(data, len, &fields) != 0) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (!passwd_store_ensure()) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    locate = find_passwd_slot(fields.id, &slot, &found);
    if (locate < 0) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (locate > 0) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    rc = passwd_store_put(slot, data, len);
    if (rc == PASSWD_STORE_OK) {
        return NKEY_STATUS_OK;
    }
    if (rc == PASSWD_STORE_CRYPTO) {
        return NKEY_STATUS_ERR_CRYPTO;
    }
    if (rc == PASSWD_STORE_FULL || rc == PASSWD_STORE_BAD) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return NKEY_STATUS_ERR_BAD_PARAM;
}

static uint8_t export_passwd(const uint8_t ident[8]) {
    uint16_t max = passwd_store_slot_max();
    uint16_t hits = 0;
    uint8_t kept[PASSWD_PLAIN_MAX];
    uint16_t kept_len = 0;
    if (!passwd_store_ensure()) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    for (uint16_t slot = 0; slot < max; slot++) {
        uint8_t plain[PASSWD_PLAIN_MAX];
        uint16_t plain_len = 0;
        rec_pw_t fields;
        if (!passwd_store_exists(slot)) {
            continue;
        }
        if (passwd_store_get(slot, plain, sizeof(plain), &plain_len) != PASSWD_STORE_OK) {
            memset(plain, 0, sizeof(plain));
            return NKEY_STATUS_ERR_STORAGE;
        }
        if (parse_passwd_tlv(plain, plain_len, &fields) == 0 && memcmp(fields.id, ident, 8) == 0) {
            hits++;
            if (hits == 1u && plain_len <= sizeof(kept)) {
                memcpy(kept, plain, plain_len);
                kept_len = plain_len;
            }
        }
        memset(plain, 0, sizeof(plain));
    }
    if (hits == 0u) {
        memset(kept, 0, sizeof(kept));
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (hits != 1u) {
        memset(kept, 0, sizeof(kept));
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (pack_record(NKEY_REC_TYPE_PASSWD, kept, kept_len) < 0) {
        memset(kept, 0, sizeof(kept));
        return NKEY_STATUS_ERR_INTERNAL;
    }
    memset(kept, 0, sizeof(kept));
    return NKEY_STATUS_OK;
}

static bool user_id_match(const CborByteString *uid, const uint8_t want[32]) {
    uint8_t padded[32];
    size_t n;
    if (uid == NULL || !uid->present || uid->data == NULL || uid->len == 0u) {
        return false;
    }
    memset(padded, 0, sizeof(padded));
    n = uid->len > 32u ? 32u : uid->len;
    memcpy(padded, uid->data, n);
    return memcmp(padded, want, 32) == 0;
}

static int copy_bytes(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_max, size_t *out_len) {
    if (src == NULL || src_len == 0u || src_len > dst_max) {
        return -1;
    }
    memcpy(dst, src, src_len);
    *out_len = src_len;
    return 0;
}

static int load_private(const Credential *credential, uint8_t *priv, size_t *priv_len) {
    const uint8_t *seed = credential->id.data;
    mbedtls_ecp_keypair key;
    int ret;
    *priv_len = 0;
    if (credential->privateKey.present) {
        if (credential->privateKey.len == 0u || credential->privateKey.len > SSH_PRIV_MAX) {
            return -1;
        }
        memcpy(priv, credential->privateKey.data, credential->privateKey.len);
        *priv_len = credential->privateKey.len;
        return 0;
    }
    if (credential->residentId.present &&
        credential_resident_id_uses_stable_keys(credential->residentId.data, credential->residentId.len)) {
        seed = credential->residentId.data;
    }
    mbedtls_ecp_keypair_init(&key);
    ret = fido_load_key((int)credential->curve, seed, &key);
    if (ret == 0) {
        ret = mbedtls_ecp_write_key_ext(&key, priv_len, priv, SSH_PRIV_MAX);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || *priv_len == 0u) {
        mbedtls_platform_zeroize(priv, SSH_PRIV_MAX);
        *priv_len = 0;
        return -1;
    }
    return 0;
}

typedef struct {
    file_t *ef;
    uint8_t priv[SSH_PRIV_MAX];
    size_t priv_len;
    uint8_t cred_id[SSH_ID_MAX];
    size_t cred_id_len;
    uint8_t rp[SSH_RP_MAX];
    size_t rp_len;
    uint8_t meta[SSH_META_MAX];
    size_t meta_len;
    uint8_t requested[SSH_ID_MAX];
    size_t requested_len;
} ssh_hit_t;

/* Vendor HID dispatch is not re-entrant. Keep the credential images off the stack. */
static ssh_hit_t g_ssh_a;
static ssh_hit_t g_ssh_b;
static uint8_t g_ssh_plain[REC_BODY_MAX];

static int take_ssh(const file_t *ef, const Credential *credential, const uint8_t rp_hash[32], ssh_hit_t *hit) {
    const uint8_t *requested;
    size_t requested_len;
    size_t meta_len = 0;
    memset(hit, 0, sizeof(*hit));
    if (!credential->id.present || !credential->rpId.present) {
        return -1;
    }
    if (credential->residentId.present && credential->residentId.len > 0u) {
        requested = credential->residentId.data;
        requested_len = credential->residentId.len;
    } else {
        requested = credential->id.data;
        requested_len = credential->id.len;
    }
    if (copy_bytes(credential->id.data, credential->id.len, hit->cred_id, sizeof(hit->cred_id), &hit->cred_id_len) != 0 ||
        copy_bytes((const uint8_t *)credential->rpId.data, credential->rpId.len, hit->rp, sizeof(hit->rp), &hit->rp_len) != 0 ||
        copy_bytes(requested, requested_len, hit->requested, sizeof(hit->requested), &hit->requested_len) != 0 ||
        load_private(credential, hit->priv, &hit->priv_len) != 0) {
        mbedtls_platform_zeroize(hit->priv, sizeof(hit->priv));
        return -1;
    }
    if (vault_encode_credential_metadata(credential, rp_hash, hit->meta, sizeof(hit->meta), &meta_len) != 0 ||
        meta_len == 0u || meta_len > sizeof(hit->meta)) {
        mbedtls_platform_zeroize(hit->priv, sizeof(hit->priv));
        return -1;
    }
    hit->meta_len = meta_len;
    hit->ef = (file_t *)ef;
    return 0;
}

static void wipe_hit(ssh_hit_t *hit) {
    mbedtls_platform_zeroize(hit->priv, sizeof(hit->priv));
    memset(hit, 0, sizeof(*hit));
}

/* Returns 0 and fills hit on exactly one match, 1 if none, 2 if ambiguous, -1 on read error. */
static int find_ssh(const uint8_t user_id[32], ssh_hit_t *hit) {
    uint16_t matches = 0;
    for (uint16_t i = 0; i < MAX_RESIDENT_CREDENTIALS; i++) {
        file_t *ef = file_search((uint16_t)(EF_CRED + i));
        uint8_t rp_hash[32];
        Credential cred;
        if (!file_has_data(ef)) {
            continue;
        }
        if (credential_resident_rp_id_hash(ef, rp_hash) != 0) {
            continue;
        }
        memset(&cred, 0, sizeof(cred));
        if (credential_load_resident(ef, rp_hash, &cred) != 0) {
            credential_free(&cred);
            continue;
        }
        if (user_id_match(&cred.userId, user_id)) {
            matches++;
            if (matches == 1u) {
                if (take_ssh(ef, &cred, rp_hash, hit) != 0) {
                    credential_free(&cred);
                    return -1;
                }
            }
        }
        credential_free(&cred);
        if (matches > 1u) {
            wipe_hit(hit);
            return 2;
        }
    }
    if (matches == 0u) {
        return 1;
    }
    return 0;
}

static int encode_ssh_plain(const ssh_hit_t *hit, uint8_t *out, size_t cap, size_t *out_len) {
    CborEncoder enc, map;
    CborError err;
    cbor_encoder_init(&enc, out, cap, 0);
    err = cbor_encoder_create_map(&enc, &map, 6);
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 1);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 1);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 2);
    }
    if (err == CborNoError) {
        err = cbor_encode_byte_string(&map, hit->cred_id, hit->cred_id_len);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 3);
    }
    if (err == CborNoError) {
        err = cbor_encode_byte_string(&map, hit->priv, hit->priv_len);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 4);
    }
    if (err == CborNoError) {
        err = cbor_encode_text_string(&map, (const char *)hit->rp, hit->rp_len);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 5);
    }
    if (err == CborNoError) {
        err = cbor_encode_byte_string(&map, hit->meta, hit->meta_len);
    }
    if (err == CborNoError) {
        err = cbor_encode_uint(&map, 6);
    }
    if (err == CborNoError) {
        err = cbor_encode_byte_string(&map, hit->requested, hit->requested_len);
    }
    if (err == CborNoError) {
        err = cbor_encoder_close_container(&enc, &map);
    }
    if (err != CborNoError) {
        return -1;
    }
    *out_len = cbor_encoder_get_buffer_size(&enc, out);
    return *out_len > 0u ? 0 : -1;
}

static int read_cbor_bytes(CborValue *it, uint8_t *dst, size_t dst_max, size_t *out_len) {
    size_t n = dst_max;
    CborError err = cbor_value_copy_byte_string(it, dst, &n, it);
    if (err != CborNoError || n == 0u || n > dst_max) {
        return -1;
    }
    *out_len = n;
    return 0;
}

static int decode_ssh_plain(const uint8_t *data, uint16_t len, ssh_hit_t *hit) {
    CborParser parser;
    CborValue it, map;
    bool saw[6] = { false, false, false, false, false, false };
    memset(hit, 0, sizeof(*hit));
    if (cbor_parser_init(data, len, 0, &parser, &it) != CborNoError ||
        !cbor_value_is_map(&it) || cbor_value_enter_container(&it, &map) != CborNoError) {
        return -1;
    }
    while (!cbor_value_at_end(&map)) {
        uint64_t key = 0;
        if (cbor_value_get_uint64(&map, &key) != CborNoError || cbor_value_advance(&map) != CborNoError) {
            return -1;
        }
        if (key == 1u) {
            uint64_t ver = 0;
            if (cbor_value_get_uint64(&map, &ver) != CborNoError || ver != 1u ||
                cbor_value_advance(&map) != CborNoError) {
                return -1;
            }
            saw[0] = true;
        } else if (key == 2u) {
            if (read_cbor_bytes(&map, hit->cred_id, sizeof(hit->cred_id), &hit->cred_id_len) != 0) {
                return -1;
            }
            saw[1] = true;
        } else if (key == 3u) {
            if (read_cbor_bytes(&map, hit->priv, sizeof(hit->priv), &hit->priv_len) != 0) {
                return -1;
            }
            saw[2] = true;
        } else if (key == 4u) {
            size_t n = sizeof(hit->rp);
            if (cbor_value_copy_text_string(&map, (char *)hit->rp, &n, &map) != CborNoError || n == 0u) {
                return -1;
            }
            hit->rp_len = n;
            saw[3] = true;
        } else if (key == 5u) {
            if (read_cbor_bytes(&map, hit->meta, sizeof(hit->meta), &hit->meta_len) != 0) {
                return -1;
            }
            saw[4] = true;
        } else if (key == 6u) {
            if (read_cbor_bytes(&map, hit->requested, sizeof(hit->requested), &hit->requested_len) != 0) {
                return -1;
            }
            saw[5] = true;
        } else if (cbor_value_advance(&map) != CborNoError) {
            return -1;
        }
    }
    for (int i = 0; i < 6; i++) {
        if (!saw[i]) {
            return -1;
        }
    }
    return 0;
}

static uint8_t import_ssh(const uint8_t *data, uint16_t len) {
    ssh_hit_t *parsed = &g_ssh_a;
    ssh_hit_t *existing = &g_ssh_b;
    uint8_t user_pad[32];
    uint8_t cred_hash[32];
    credential_import_record_t rec;
    CborParser parser;
    CborValue it, map;
    int found;
    int rc;
    memset(parsed, 0, sizeof(*parsed));
    if (decode_ssh_plain(data, len, parsed) != 0) {
        wipe_hit(parsed);
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    /* user.id lives in metadata key 0x03. */
    memset(user_pad, 0, sizeof(user_pad));
    if (cbor_parser_init(parsed->meta, parsed->meta_len, 0, &parser, &it) != CborNoError ||
        !cbor_value_is_map(&it) || cbor_value_enter_container(&it, &map) != CborNoError) {
        wipe_hit(parsed);
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    {
        bool got_user = false;
        while (!cbor_value_at_end(&map)) {
            uint64_t key = 0;
            if (cbor_value_get_uint64(&map, &key) != CborNoError || cbor_value_advance(&map) != CborNoError) {
                wipe_hit(parsed);
                return NKEY_STATUS_ERR_BAD_PARAM;
            }
            if (key == 0x03u) {
                uint8_t raw[32];
                size_t n = sizeof(raw);
                if (cbor_value_copy_byte_string(&map, raw, &n, &map) != CborNoError || n == 0u || n > 32u) {
                    wipe_hit(parsed);
                    return NKEY_STATUS_ERR_BAD_PARAM;
                }
                memcpy(user_pad, raw, n);
                got_user = true;
            } else if (cbor_value_advance(&map) != CborNoError) {
                wipe_hit(parsed);
                return NKEY_STATUS_ERR_BAD_PARAM;
            }
        }
        if (!got_user) {
            wipe_hit(parsed);
            return NKEY_STATUS_ERR_BAD_PARAM;
        }
    }
    memset(existing, 0, sizeof(*existing));
    found = find_ssh(user_pad, existing);
    if (found < 0) {
        wipe_hit(parsed);
        wipe_hit(existing);
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (found == 2) {
        wipe_hit(parsed);
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (found == 0) {
        if (credential_resident_delete(existing->ef) != 0) {
            wipe_hit(parsed);
            wipe_hit(existing);
            return NKEY_STATUS_ERR_STORAGE;
        }
        wipe_hit(existing);
    }
    if (!sha256_of(parsed->requested, (uint16_t)parsed->requested_len, cred_hash)) {
        wipe_hit(parsed);
        return NKEY_STATUS_ERR_CRYPTO;
    }
    memset(&rec, 0, sizeof(rec));
    rec.credential_id = parsed->cred_id;
    rec.credential_id_len = parsed->cred_id_len;
    rec.private_key = parsed->priv;
    rec.private_key_len = parsed->priv_len;
    rec.rp_id = parsed->rp;
    rec.rp_id_len = parsed->rp_len;
    rec.metadata = parsed->meta;
    rec.metadata_len = parsed->meta_len;
    rec.requested_id = parsed->requested;
    rec.requested_id_len = parsed->requested_len;
    rec.credential_hash = cred_hash;
    rc = credential_import(&rec);
    wipe_hit(parsed);
    mbedtls_platform_zeroize(cred_hash, sizeof(cred_hash));
    if (rc != 0) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return NKEY_STATUS_OK;
}

static uint8_t export_ssh(const uint8_t user_id[32]) {
    size_t plain_len = 0;
    int found = find_ssh(user_id, &g_ssh_a);
    int packed;
    if (found == 1) {
        wipe_hit(&g_ssh_a);
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (found == 2) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (found < 0) {
        wipe_hit(&g_ssh_a);
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (encode_ssh_plain(&g_ssh_a, g_ssh_plain, sizeof(g_ssh_plain), &plain_len) != 0 || plain_len > 65535u) {
        wipe_hit(&g_ssh_a);
        mbedtls_platform_zeroize(g_ssh_plain, sizeof(g_ssh_plain));
        return NKEY_STATUS_ERR_INTERNAL;
    }
    packed = pack_record(NKEY_REC_TYPE_SSH, g_ssh_plain, (uint16_t)plain_len);
    wipe_hit(&g_ssh_a);
    mbedtls_platform_zeroize(g_ssh_plain, sizeof(g_ssh_plain));
    if (packed < 0) {
        return NKEY_STATUS_ERR_INTERNAL;
    }
    return NKEY_STATUS_OK;
}

static nkey_record_result_t finish_status(uint8_t status) {
    if (status == NKEY_STATUS_OK) {
        /* Export success left the record in g_body. Import success has no body.
         * Callers of import pass a zero length by using fail-style empty. */
        return result_of(NKEY_STATUS_OK, NULL, 0);
    }
    if (status == NKEY_STATUS_ERR_BAD_PARAM) {
        return fail(status, "bad record");
    }
    if (status == NKEY_STATUS_ERR_STORAGE) {
        return fail(status, "storage");
    }
    if (status == NKEY_STATUS_ERR_CRYPTO) {
        return fail(status, "crypto");
    }
    return fail(status, "internal");
}

static nkey_record_result_t import_record(const uint8_t *data, uint16_t len) {
    uint16_t rec_len;
    uint16_t payload_len;
    uint8_t expect[32];
    uint8_t type;
    const uint8_t *payload;
    uint8_t status;
    if (data == NULL || len < NKEY_REC_HEAD) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
    }
    type = data[0];
    rec_len = (uint16_t)(((uint16_t)data[1] << 8) | data[2]);
    if (rec_len < NKEY_REC_HEAD || rec_len != len) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
    }
    payload_len = (uint16_t)(rec_len - NKEY_REC_HEAD);
    payload = data + NKEY_REC_HEAD;
    if (!sha256_of(payload, payload_len, expect) || memcmp(expect, data + 3, 32) != 0) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "sha256 mismatch");
    }
    if (!type_supported(type)) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "unsupported type");
    }
    if (type == NKEY_REC_TYPE_INDEX) {
        status = import_index(payload, payload_len);
    } else if (type == NKEY_REC_TYPE_PASSWD) {
        status = import_passwd(payload, payload_len);
    } else {
        status = import_ssh(payload, payload_len);
    }
    return finish_status(status);
}

static nkey_record_result_t export_record(const uint8_t *data, uint16_t len) {
    uint8_t type;
    uint8_t status;
    if (data == NULL || len < 1u) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
    }
    type = data[0];
    if (!type_supported(type)) {
        return fail(NKEY_STATUS_ERR_BAD_PARAM, "unsupported type");
    }
    if (type == NKEY_REC_TYPE_INDEX) {
        if (len != 33u) {
            return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
        }
        status = export_index(data + 1);
    } else if (type == NKEY_REC_TYPE_PASSWD) {
        if (len != 9u) {
            return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
        }
        status = export_passwd(data + 1);
    } else {
        if (len != 33u) {
            return fail(NKEY_STATUS_ERR_BAD_PARAM, "bad length");
        }
        status = export_ssh(data + 1);
    }
    if (status != NKEY_STATUS_OK) {
        return finish_status(status);
    }
    {
        uint16_t rec_len = (uint16_t)(((uint16_t)g_body[1] << 8) | g_body[2]);
        return result_of(NKEY_STATUS_OK, g_body, rec_len);
    }
}

nkey_record_result_t nkey_record_dispatch(uint8_t cmd2, const uint8_t *data, uint16_t len,
                                          bool is_encrypted) {
    if (!is_encrypted) {
        return fail(NKEY_STATUS_ERR_INVALID_STATE, "encryption required");
    }
    if (!maintenance_skip_button()) {
        return fail(NKEY_STATUS_ERR_AUTH_REQUIRED, "maintenance closed");
    }
    if (cmd2 == NKEY_CMD2_RECORD_IMPORT) {
        return import_record(data, len);
    }
    if (cmd2 == NKEY_CMD2_RECORD_EXPORT) {
        return export_record(data, len);
    }
    return fail(NKEY_STATUS_ERR_UNSUPPORTED_CMD, "unsupported cmd");
}
