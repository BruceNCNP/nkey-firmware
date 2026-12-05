/*
 * On-board ssh-ed25519 slots. Vendor HID dispatch is not re-entrant.
 */

#include "ssh_store.h"

#include "picokeys.h"
#include "file.h"
#include "flash.h"
#include "random.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#ifdef MBEDTLS_EDDSA_C
#include "mbedtls/eddsa.h"
#endif

#include <string.h>

#define SSH_COMMIT_TIMEOUT_MS 500u
#define SSH_KEY_LEN 32u
#define SSH_PLAIN_MAX SSH_LIST_ENTRY_MAX
#define SSH_RECORD_MAX (8u + 12u + SSH_PLAIN_MAX + 16u)

_Static_assert(SSH_SLOT_MAX == 255u, "ssh slot count");
_Static_assert((uint16_t)(SSH_FID_BASE + SSH_SLOT_MAX - 1u) == 0xE5FEu, "last ssh slot fid");
_Static_assert(SSH_KEY_FID == 0xE5FFu, "ssh storage key fid");
_Static_assert((uint16_t)(SSH_FID_BASE + SSH_SLOT_MAX - 1u) < SSH_KEY_FID, "key fid collides");
_Static_assert(SSH_PLAIN_MAX == 323u, "ssh plaintext ceiling");

static uint8_t root_key[SSH_KEY_LEN];
static bool ready;
static uint8_t g_plain[SSH_PLAIN_MAX];

static const uint8_t slot_salt[16] = {
    'n', 'k', 'e', 'y', '-', 's', 's', 'h', '-', 's', 'l', 'o', 't', '-', 's', '1'
};
static const char slot_info[] = "nkey-ssh-slot-enc-v1";

typedef struct {
    uint16_t slot;
    uint16_t payload_len;
    uint16_t total;
} ssh_rec_t;

static uint16_t slot_fid(uint16_t slot) {
    return (uint16_t)(SSH_FID_BASE + slot);
}

static bool text_ok(const uint8_t *p, uint8_t n) {
    for (uint8_t i = 0; i < n; i++) {
        if (p[i] <= 0x1fu) {
            return false;
        }
    }
    return true;
}

static bool rec_parse(const uint8_t *p, uint32_t len, ssh_rec_t *rec) {
    uint16_t slot;
    uint16_t payload_len;
    uint32_t total;
    if (p == NULL || len < 8u) {
        return false;
    }
    if (p[0] != 'S' || p[1] != 'S' || p[2] != 0x01u) {
        return false;
    }
    slot = get_uint16_be(p + 4);
    payload_len = get_uint16_be(p + 6);
    if (payload_len < 28u || payload_len > (12u + SSH_PLAIN_MAX + 16u)) {
        return false;
    }
    total = 8u + payload_len;
    if (total > len || total > SSH_RECORD_MAX || slot >= SSH_SLOT_MAX) {
        return false;
    }
    rec->slot = slot;
    rec->payload_len = payload_len;
    rec->total = (uint16_t)total;
    return true;
}

static const uint8_t *slot_record(uint16_t slot, ssh_rec_t *rec) {
    file_t *ef;
    const uint8_t *p;
    if (slot >= SSH_SLOT_MAX) {
        return NULL;
    }
    ef = file_search(slot_fid(slot));
    if (!file_has_data(ef)) {
        return NULL;
    }
    p = file_get_data(ef);
    if (!rec_parse(p, file_get_size(ef), rec) || rec->slot != slot) {
        return NULL;
    }
    return p;
}

static int load_or_create_root_key(void) {
    file_t *ef;
    const uint8_t *stored;

    ef = file_search(SSH_KEY_FID);
    if (ef != NULL && file_has_data(ef)) {
        if (file_get_size(ef) != SSH_KEY_LEN) {
            return -1;
        }
        stored = file_get_data(ef);
        if (stored == NULL) {
            return -1;
        }
        memcpy(root_key, stored, SSH_KEY_LEN);
        return 0;
    }
    if (random_fill_buffer(BYTE_ARRAY(root_key, SSH_KEY_LEN)) != 0) {
        mbedtls_platform_zeroize(root_key, sizeof(root_key));
        return -1;
    }
    ef = file_new(SSH_KEY_FID);
    if (ef == NULL) {
        mbedtls_platform_zeroize(root_key, sizeof(root_key));
        return -1;
    }
    if (file_put_data(ef, CONST_BYTE_ARRAY(root_key, SSH_KEY_LEN)) != PICOKEYS_OK ||
        !flash_commit_sync(SSH_COMMIT_TIMEOUT_MS)) {
        mbedtls_platform_zeroize(root_key, sizeof(root_key));
        return -1;
    }
    stored = file_get_data(ef);
    if (file_get_size(ef) != SSH_KEY_LEN || stored == NULL ||
        memcmp(stored, root_key, SSH_KEY_LEN) != 0) {
        mbedtls_platform_zeroize(root_key, sizeof(root_key));
        return -1;
    }
    return 0;
}

static int slot_enc_key(uint8_t key[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return SSH_STORE_CRYPTO;
    }
    if (mbedtls_hkdf(md, slot_salt, sizeof(slot_salt), root_key, sizeof(root_key),
                     (const uint8_t *)slot_info, sizeof(slot_info) - 1u, key, 32) != 0) {
        return SSH_STORE_CRYPTO;
    }
    return SSH_STORE_OK;
}

static void storage_aad(uint16_t slot, uint8_t aad[10]) {
    memcpy(aad, "SSHSLTv1", 8);
    put_uint16_be(slot, aad + 8);
}

static int gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t aad[10],
                       const uint8_t *plain, uint16_t plain_len, uint8_t *ct, uint8_t tag[16]) {
    mbedtls_gcm_context gcm;
    int ret;
    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (ret == 0) {
        ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain_len, nonce, 12, aad, 10,
                                        plain, ct, 16, tag);
    }
    mbedtls_gcm_free(&gcm);
    return ret;
}

static int gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t aad[10],
                       const uint8_t *ct, uint16_t ct_len, const uint8_t tag[16], uint8_t *plain) {
    mbedtls_gcm_context gcm;
    int ret;
    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (ret == 0) {
        ret = mbedtls_gcm_auth_decrypt(&gcm, ct_len, nonce, 12, aad, 10, tag, 16, ct, plain);
    }
    mbedtls_gcm_free(&gcm);
    return ret;
}

static int store_record(uint16_t slot, const uint8_t *rec, uint16_t total) {
    file_t *ef = file_new(slot_fid(slot));
    int wr;
    if (ef == NULL) {
        return SSH_STORE_FULL;
    }
    wr = file_put_data(ef, CONST_BYTE_ARRAY(rec, total));
    if (wr == PICOKEYS_ERR_NO_MEMORY) {
        return SSH_STORE_FULL;
    }
    if (wr != PICOKEYS_OK) {
        return SSH_STORE_BAD;
    }
    if (!flash_commit_sync(SSH_COMMIT_TIMEOUT_MS)) {
        return SSH_STORE_BAD;
    }
    return SSH_STORE_OK;
}

static int seal_slot(uint16_t slot, const uint8_t *plain, uint16_t plain_len) {
    uint8_t rec[SSH_RECORD_MAX];
    uint8_t key[32];
    uint8_t aad[10];
    uint16_t payload_len;
    uint16_t total;
    int rc;

    if (plain == NULL || plain_len == 0u || plain_len > SSH_PLAIN_MAX) {
        return SSH_STORE_BAD;
    }
    payload_len = (uint16_t)(12u + plain_len + 16u);
    total = (uint16_t)(8u + payload_len);
    memset(rec, 0, sizeof(rec));
    rec[0] = 'S';
    rec[1] = 'S';
    rec[2] = 0x01u;
    rec[3] = 0x00u;
    put_uint16_be(slot, rec + 4);
    put_uint16_be(payload_len, rec + 6);
    rc = slot_enc_key(key);
    if (rc == SSH_STORE_OK && random_fill_buffer(BYTE_ARRAY(rec + 8, 12)) != 0) {
        rc = SSH_STORE_CRYPTO;
    }
    if (rc == SSH_STORE_OK) {
        storage_aad(slot, aad);
        if (gcm_encrypt(key, rec + 8, aad, plain, plain_len, rec + 20, rec + 20 + plain_len) != 0) {
            rc = SSH_STORE_CRYPTO;
        }
    }
    if (rc == SSH_STORE_OK) {
        rc = store_record(slot, rec, total);
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return rc;
}

static int open_slot(uint16_t slot, uint16_t *plain_len) {
    ssh_rec_t rec;
    const uint8_t *p;
    uint16_t ct_len;
    uint8_t key[32];
    uint8_t aad[10];
    int rc;

    p = slot_record(slot, &rec);
    if (p == NULL || plain_len == NULL) {
        return SSH_STORE_NOT_FOUND;
    }
    ct_len = (uint16_t)(rec.payload_len - 28u);
    if (ct_len > SSH_PLAIN_MAX) {
        return SSH_STORE_BAD;
    }
    rc = slot_enc_key(key);
    if (rc == SSH_STORE_OK) {
        storage_aad(slot, aad);
        if (gcm_decrypt(key, p + 8, aad, p + 20, ct_len, p + 20 + ct_len, g_plain) != 0) {
            mbedtls_platform_zeroize(g_plain, sizeof(g_plain));
            rc = SSH_STORE_CRYPTO;
        } else {
            *plain_len = ct_len;
        }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    return rc;
}

static int pub_from_seed(const uint8_t seed[SSH_USER_ID_LEN], uint8_t pub[SSH_PUBKEY_LEN]) {
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t olen = 0;
    int ret;
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_ED25519, &key, seed, SSH_USER_ID_LEN);
    if (ret == 0) {
        ret = mbedtls_ecp_keypair_calc_public(&key, random_fill_iterator, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&key.grp, &key.Q, MBEDTLS_ECP_PF_COMPRESSED, &olen, pub,
                                              SSH_PUBKEY_LEN);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_PUBKEY_LEN) {
        return -1;
    }
    return 0;
#else
    (void)seed;
    (void)pub;
    return -1;
#endif
}

static int gen_ed25519(uint8_t seed[SSH_USER_ID_LEN], uint8_t pub[SSH_PUBKEY_LEN]) {
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t slen = 0;
    size_t olen = 0;
    int ret;
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_ED25519, &key, random_fill_iterator, NULL);
    if (ret == 0) {
        ret = mbedtls_ecp_write_key_ext(&key, &slen, seed, SSH_USER_ID_LEN);
    }
    if (ret == 0 && slen != SSH_USER_ID_LEN) {
        ret = -1;
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&key.grp, &key.Q, MBEDTLS_ECP_PF_COMPRESSED, &olen, pub,
                                              SSH_PUBKEY_LEN);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_PUBKEY_LEN) {
        mbedtls_platform_zeroize(seed, SSH_USER_ID_LEN);
        return -1;
    }
    return 0;
#else
    (void)seed;
    (void)pub;
    return -1;
#endif
}

static int sign_seed(const uint8_t seed[SSH_USER_ID_LEN], const uint8_t *msg, uint16_t msg_len,
                     uint8_t sig[SSH_SIG_LEN]) {
#ifdef MBEDTLS_EDDSA_C
    mbedtls_ecp_keypair key;
    size_t olen = 0;
    int ret;
    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_ED25519, &key, seed, SSH_USER_ID_LEN);
    if (ret == 0) {
        ret = mbedtls_eddsa_write_signature(&key, msg, msg_len, sig, SSH_SIG_LEN, &olen,
                                             MBEDTLS_EDDSA_PURE, NULL, 0, random_fill_iterator, NULL);
    }
    mbedtls_ecp_keypair_free(&key);
    if (ret != 0 || olen != SSH_SIG_LEN) {
        mbedtls_platform_zeroize(sig, SSH_SIG_LEN);
        return -1;
    }
    return 0;
#else
    (void)seed;
    (void)msg;
    (void)msg_len;
    (void)sig;
    return -1;
#endif
}

/* Fills item from g_plain. Returns 0, -1 (bad record), or -2 (pubkey derive failed). */
static int parse_plain(uint16_t plain_len, ssh_public_t *item) {
    uint16_t pos;
    uint8_t rp_len;
    uint8_t un_len;
    uint8_t dn_len;
    const uint8_t *seed;
    if (item == NULL || plain_len < 68u || plain_len > SSH_PLAIN_MAX) {
        return -1;
    }
    memset(item, 0, sizeof(*item));
    memcpy(item->user_id, g_plain, SSH_USER_ID_LEN);
    seed = g_plain + SSH_USER_ID_LEN;
    pos = (uint16_t)(SSH_USER_ID_LEN + SSH_USER_ID_LEN);
    if (pos >= plain_len) {
        return -1;
    }
    rp_len = g_plain[pos++];
    if (rp_len < 1u || rp_len > SSH_RP_ID_MAX || (uint16_t)(pos + rp_len) > plain_len) {
        return -1;
    }
    memcpy(item->rp_id, g_plain + pos, rp_len);
    item->rp_len = rp_len;
    pos = (uint16_t)(pos + rp_len);
    if (pos >= plain_len) {
        return -1;
    }
    un_len = g_plain[pos++];
    if (un_len > SSH_USER_NAME_MAX || (uint16_t)(pos + un_len) > plain_len) {
        return -1;
    }
    if (un_len > 0u) {
        memcpy(item->user_name, g_plain + pos, un_len);
    }
    item->user_name_len = un_len;
    pos = (uint16_t)(pos + un_len);
    if (pos >= plain_len) {
        return -1;
    }
    dn_len = g_plain[pos++];
    if (dn_len > SSH_DISPLAY_MAX || (uint16_t)(pos + dn_len) != plain_len) {
        return -1;
    }
    if (dn_len > 0u) {
        memcpy(item->display_name, g_plain + pos, dn_len);
    }
    item->display_len = dn_len;
    if (!text_ok(item->rp_id, item->rp_len) || !text_ok(item->user_name, item->user_name_len) ||
        !text_ok(item->display_name, item->display_len)) {
        return -1;
    }
    if (pub_from_seed(seed, item->pubkey) != 0) {
        return -2;
    }
    return 0;
}

static void wipe_plain(void) {
    mbedtls_platform_zeroize(g_plain, sizeof(g_plain));
}

/* 0 = one match, 1 = none and *slot_out is an empty slot, 2 = ambiguous, 3 = full, -1 = error. */
static int locate(const uint8_t user_id[SSH_USER_ID_LEN], uint16_t *slot_out, int *err) {
    uint16_t empty = SSH_SLOT_MAX;
    uint16_t matches = 0;
    uint16_t hit = 0;
    *err = SSH_STORE_OK;
    for (uint16_t slot = 0; slot < SSH_SLOT_MAX; slot++) {
        uint16_t plain_len = 0;
        ssh_public_t item;
        int opened;
        int parsed;
        if (!file_has_data(file_search(slot_fid(slot)))) {
            if (empty == SSH_SLOT_MAX) {
                empty = slot;
            }
            continue;
        }
        opened = open_slot(slot, &plain_len);
        if (opened != SSH_STORE_OK) {
            wipe_plain();
            *err = (opened == SSH_STORE_NOT_FOUND) ? SSH_STORE_BAD : opened;
            return -1;
        }
        parsed = parse_plain(plain_len, &item);
        wipe_plain();
        if (parsed == -2) {
            *err = SSH_STORE_CRYPTO;
            return -1;
        }
        if (parsed != 0) {
            *err = SSH_STORE_BAD;
            return -1;
        }
        if (memcmp(item.user_id, user_id, SSH_USER_ID_LEN) == 0) {
            matches++;
            hit = slot;
        }
        mbedtls_platform_zeroize(&item, sizeof(item));
        if (matches > 1u) {
            return 2;
        }
    }
    if (matches == 1u) {
        *slot_out = hit;
        return 0;
    }
    if (empty == SSH_SLOT_MAX) {
        return 3;
    }
    *slot_out = empty;
    return 1;
}

static int encode_plain(uint8_t *out, uint16_t cap, uint16_t *out_len, const uint8_t user_id[32],
                        const uint8_t seed[32], const uint8_t *rp, uint8_t rp_len,
                        const uint8_t *user_name, uint8_t un_len, const uint8_t *display,
                        uint8_t dn_len) {
    uint16_t total = (uint16_t)(64u + 1u + rp_len + 1u + un_len + 1u + dn_len);
    uint16_t pos = 0;
    if (total > cap) {
        return -1;
    }
    memcpy(out + pos, user_id, 32);
    pos = 32;
    memcpy(out + pos, seed, 32);
    pos = 64;
    out[pos++] = rp_len;
    if (rp_len > 0u && rp != NULL) {
        memcpy(out + pos, rp, rp_len);
        pos = (uint16_t)(pos + rp_len);
    }
    out[pos++] = un_len;
    if (un_len > 0u && user_name != NULL) {
        memcpy(out + pos, user_name, un_len);
        pos = (uint16_t)(pos + un_len);
    }
    out[pos++] = dn_len;
    if (dn_len > 0u && display != NULL) {
        memcpy(out + pos, display, dn_len);
        pos = (uint16_t)(pos + dn_len);
    }
    *out_len = pos;
    return 0;
}

void ssh_store_init(void) {
    if (ready) {
        return;
    }
    mbedtls_platform_zeroize(root_key, sizeof(root_key));
    if (load_or_create_root_key() != 0) {
        mbedtls_platform_zeroize(root_key, sizeof(root_key));
        return;
    }
    ready = true;
}

bool ssh_store_ready(void) {
    return ready;
}

static bool ensure(void) {
    if (!ready) {
        ssh_store_init();
    }
    return ready;
}

int ssh_store_create(bool overwrite, const uint8_t user_id[SSH_USER_ID_LEN], const uint8_t *rp_id,
                     uint8_t rp_len, const uint8_t *user_name, uint8_t user_name_len,
                     const uint8_t *display_name, uint8_t display_len,
                     uint8_t pubkey_out[SSH_PUBKEY_LEN]) {
    uint16_t slot = 0;
    int err = SSH_STORE_OK;
    int found;
    uint8_t seed[SSH_USER_ID_LEN];
    uint8_t pub[SSH_PUBKEY_LEN];
    uint8_t plain[SSH_PLAIN_MAX];
    uint16_t plain_len = 0;
    int rc;

    if (!ensure()) {
        return SSH_STORE_CRYPTO;
    }
    if (user_id == NULL || pubkey_out == NULL || rp_len < 1u || rp_len > SSH_RP_ID_MAX ||
        user_name_len > SSH_USER_NAME_MAX || display_len > SSH_DISPLAY_MAX) {
        return SSH_STORE_BAD;
    }
    found = locate(user_id, &slot, &err);
    if (found < 0) {
        return err;
    }
    if (found == 2) {
        return SSH_STORE_BAD;
    }
    if (found == 0 && !overwrite) {
        return SSH_STORE_EXISTS;
    }
    if (found == 3) {
        return SSH_STORE_FULL;
    }
    if (gen_ed25519(seed, pub) != 0) {
        mbedtls_platform_zeroize(seed, sizeof(seed));
        return SSH_STORE_CRYPTO;
    }
    if (encode_plain(plain, sizeof(plain), &plain_len, user_id, seed, rp_id, rp_len, user_name,
                     user_name_len, display_name, display_len) != 0) {
        rc = SSH_STORE_BAD;
    } else {
        rc = seal_slot(slot, plain, plain_len);
    }
    if (rc == SSH_STORE_OK) {
        memcpy(pubkey_out, pub, SSH_PUBKEY_LEN);
    }
    mbedtls_platform_zeroize(seed, sizeof(seed));
    mbedtls_platform_zeroize(plain, sizeof(plain));
    return rc;
}

int ssh_store_delete(const uint8_t user_id[SSH_USER_ID_LEN]) {
    uint16_t slot = 0;
    int err = SSH_STORE_OK;
    int found;
    file_t *ef;
    if (!ensure()) {
        return SSH_STORE_CRYPTO;
    }
    if (user_id == NULL) {
        return SSH_STORE_BAD;
    }
    found = locate(user_id, &slot, &err);
    if (found < 0) {
        return err;
    }
    if (found == 2) {
        return SSH_STORE_BAD;
    }
    if (found != 0) {
        return SSH_STORE_NOT_FOUND;
    }
    ef = file_search(slot_fid(slot));
    if (!file_has_data(ef)) {
        return SSH_STORE_NOT_FOUND;
    }
    if (file_delete(ef) != PICOKEYS_OK) {
        return SSH_STORE_BAD;
    }
    return SSH_STORE_OK;
}

int ssh_store_sign(const uint8_t user_id[SSH_USER_ID_LEN], const uint8_t *msg, uint16_t msg_len,
                   uint8_t sig_out[SSH_SIG_LEN]) {
    uint16_t slot = 0;
    int err = SSH_STORE_OK;
    int found;
    uint16_t plain_len = 0;
    uint8_t seed[SSH_USER_ID_LEN];
    int rc;
    if (!ensure()) {
        return SSH_STORE_CRYPTO;
    }
    if (user_id == NULL || msg == NULL || sig_out == NULL || msg_len == 0u ||
        msg_len > SSH_CHALLENGE_MAX) {
        return SSH_STORE_BAD;
    }
    found = locate(user_id, &slot, &err);
    if (found < 0) {
        return err;
    }
    if (found == 2) {
        return SSH_STORE_BAD;
    }
    if (found != 0) {
        return SSH_STORE_NOT_FOUND;
    }
    rc = open_slot(slot, &plain_len);
    if (rc != SSH_STORE_OK) {
        wipe_plain();
        return rc;
    }
    if (plain_len < 64u) {
        wipe_plain();
        return SSH_STORE_BAD;
    }
    memcpy(seed, g_plain + SSH_USER_ID_LEN, SSH_USER_ID_LEN);
    wipe_plain();
    if (sign_seed(seed, msg, msg_len, sig_out) != 0) {
        rc = SSH_STORE_CRYPTO;
    } else {
        rc = SSH_STORE_OK;
    }
    mbedtls_platform_zeroize(seed, sizeof(seed));
    return rc;
}

int ssh_store_next(uint16_t start_slot, uint16_t *slot_out, ssh_public_t *item) {
    if (!ensure()) {
        return SSH_STORE_CRYPTO;
    }
    if (slot_out == NULL || item == NULL) {
        return SSH_STORE_BAD;
    }
    for (uint16_t slot = start_slot; slot < SSH_SLOT_MAX; slot++) {
        uint16_t plain_len = 0;
        int opened;
        int parsed;
        if (!file_has_data(file_search(slot_fid(slot)))) {
            continue;
        }
        opened = open_slot(slot, &plain_len);
        if (opened != SSH_STORE_OK) {
            wipe_plain();
            return opened;
        }
        parsed = parse_plain(plain_len, item);
        wipe_plain();
        if (parsed == -2) {
            return SSH_STORE_CRYPTO;
        }
        if (parsed != 0) {
            return SSH_STORE_BAD;
        }
        *slot_out = slot;
        return SSH_STORE_OK;
    }
    return SSH_STORE_NOT_FOUND;
}
