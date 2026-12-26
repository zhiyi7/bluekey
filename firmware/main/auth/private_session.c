#include "private_session_internal.h"
#include "hal/mlkem768.h"
#include "protocol/private_record.h"
#include "auth/private_protocol_owner.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "hal/platform_runtime.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <string.h>

static const uint8_t prefix[] = "SteadKey-Private-v2";
enum { PRIVATE_SUITE_P256_MLKEM768_AES256 = 2 };
static steadkey_private_owner_state owner_state;
static int64_t disconnected_at;

static uint32_t link_connection(uint8_t carrier, uint16_t connection)
{
    return (uint32_t)carrier << 16 | connection;
}

static void owner_publish(uint32_t connection, uint32_t generation)
{
    platform_private_link_lock();
    steadkey_private_owner_publish(&owner_state, connection, generation);
    disconnected_at = 0;
    platform_private_link_unlock();
}

static void owner_release(uint32_t connection, uint32_t generation)
{
    platform_private_link_lock();
    steadkey_private_owner_release(&owner_state, connection, generation);
    platform_private_link_unlock();
}

static int64_t owner_take_disconnect(uint32_t connection, uint32_t generation)
{
    platform_private_link_lock();
    bool disconnected = steadkey_private_owner_take_disconnect(&owner_state, connection, generation);
    const int64_t at = disconnected ? disconnected_at : 0;
    platform_private_link_unlock();
    return at;
}

static bool owner_is_connected(uint32_t connection, uint32_t generation)
{
    platform_private_link_lock();
    bool connected = steadkey_private_owner_is(&owner_state, connection, generation) &&
                     !owner_state.disconnected;
    platform_private_link_unlock();
    return connected;
}

static struct {
    bool active;
    uint32_t connection;
    uint32_t generation;
    uint8_t peer[7];
    int64_t expires_at;
    uint8_t client_random[32], device_random[32];
    uint8_t client_public[65], device_public[65];
    uint8_t client_kem_hash[32], kem_ct_hash[32];
    uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES];
    uint8_t transcript_hash[32];
    uint8_t client_finished_key[32], device_finished_key[32];
    uint8_t device_proof[32];
    struct {
        bool ready, has_last_request;
        uint8_t session_id[16], last_rx_hash[32];
        uint64_t rx_next, tx_next, last_rx_sequence;
        uint32_t last_message_id;
        uint8_t last_response[STEADKEY_PRIVATE_MAX_RECORD_BYTES];
        size_t last_response_length;
    } record;
    uint8_t rx_key[32], tx_key[32], rx_iv[12], tx_iv[12];
} session;

static uint8_t ended_session[16];
static int64_t ended_at;

static void clear_session_at(int64_t end)
{
    if (session.record.ready) {
        memcpy(ended_session, session.record.session_id, sizeof(ended_session));
        ended_at = end;
    }
    if (session.active) owner_release(session.connection, session.generation);
    steadkey_private_record_clear_assembly();
    mbedtls_platform_zeroize(&session, sizeof(session));
}

static void clear_session(void)
{
    const int64_t now = platform_time_us();
    clear_session_at(session.active && session.expires_at < now ? session.expires_at : now);
}

static void consume_disconnect(void)
{
    const int64_t at = session.active ? owner_take_disconnect(session.connection, session.generation) : 0;
    if (at) clear_session_at(at < session.expires_at ? at : session.expires_at);
}

int64_t steadkey_private_session_ended_at(const uint8_t session_id[16])
{
    if (session.record.ready &&
        !mbedtls_ct_memcmp(session.record.session_id, session_id, sizeof(session.record.session_id))) {
        platform_private_link_lock();
        const int64_t at = owner_state.disconnected ? disconnected_at : 0;
        platform_private_link_unlock();
        if (at && at < session.expires_at) return at;
        return platform_time_us() >= session.expires_at ? session.expires_at : 0;
    }
    return ended_at && !mbedtls_ct_memcmp(ended_session, session_id, sizeof(ended_session)) ? ended_at : 0;
}

static bool owner_matches(const steadkey_private_link *link)
{
    consume_disconnect();
    if (!session.active || platform_time_us() >= session.expires_at) {
        clear_session();
        return false;
    }
    return session.connection == link_connection(link->carrier, link->connection) &&
           session.generation == link->generation && !memcmp(session.peer, link->peer, sizeof(session.peer));
}


void steadkey_private_auth_tick(void)
{
    consume_disconnect();
    if (session.active && platform_time_us() >= session.expires_at) clear_session();
}

bool steadkey_private_auth_record_owned(const steadkey_private_link *link)
{
    return owner_matches(link);
}

bool steadkey_private_auth_record_connected(const steadkey_private_link *link)
{
    return owner_is_connected(link_connection(link->carrier, link->connection), link->generation);
}

bool steadkey_private_session_current(uint8_t session_id[16])
{
    if (!session_id) return false;
    consume_disconnect();
    if (!session.active) return false;
    if (platform_time_us() >= session.expires_at) {
        clear_session();
        return false;
    }
    /* A pending handshake is still owned by its link.  Keep it alive until
     * handshake_finish; the relay task must not race the two-step exchange. */
    if (!session.record.ready) return false;
    memcpy(session_id, session.record.session_id, sizeof(session.record.session_id));
    return true;
}

bool steadkey_private_session_is_current(const uint8_t session_id[16])
{
    return session_id && session.active && session.record.ready && platform_time_us() < session.expires_at &&
           !mbedtls_ct_memcmp(session_id, session.record.session_id, sizeof(session.record.session_id)) &&
           owner_is_connected(session.connection, session.generation);
}

static bool derive_label(const uint8_t salt[32], const uint8_t secret[64], const uint8_t transcript_hash[32],
                         const char *label, uint8_t *output, size_t output_length)
{
    uint8_t info[sizeof(prefix) + 1 + 32 + 1 + 32];
    size_t length = 0, label_length = strlen(label);
    if (label_length > 32 || output_length > UINT8_MAX * 32) return false;
    memcpy(info + length, prefix, sizeof(prefix) - 1); length += sizeof(prefix) - 1;
    info[length++] = 0;
    memcpy(info + length, label, label_length); length += label_length;
    info[length++] = 0;
    memcpy(info + length, transcript_hash, 32); length += 32;
    steadkey_result status = steadkey_hkdf_sha256(salt, 32, secret, 64, info, length,
                                                       output, output_length);
    mbedtls_platform_zeroize(info, sizeof(info));
    return status == STEADKEY_OK;
}

static bool derive_keys(const uint8_t shared_secret[64])
{
    uint8_t transcript[sizeof(prefix) + 1 + 3 + 32 + 32 + 65 + 65 + 32 + 32];
    size_t length = 0;
    memcpy(transcript + length, prefix, sizeof(prefix) - 1); length += sizeof(prefix) - 1;
    transcript[length++] = 0;
    transcript[length++] = STEADKEY_PRIVATE_VERSION;
    transcript[length++] = PRIVATE_SUITE_P256_MLKEM768_AES256; // P-256 + ML-KEM-768 / HKDF-SHA-256 / AES-256-GCM.
    transcript[length++] = (uint8_t)(session.connection >> 16);
    memcpy(transcript + length, session.client_random, 32); length += 32;
    memcpy(transcript + length, session.device_random, 32); length += 32;
    memcpy(transcript + length, session.client_public, 65); length += 65;
    memcpy(transcript + length, session.device_public, 65); length += 65;
    memcpy(transcript + length, session.client_kem_hash, 32); length += 32;
    memcpy(transcript + length, session.kem_ct_hash, 32); length += 32;
    uint8_t transcript_hash[32], salt_input[sizeof(prefix) + 1 + 4 + 1 + 64], salt[32];
    size_t salt_length = 0;
    memcpy(salt_input + salt_length, prefix, sizeof(prefix) - 1); salt_length += sizeof(prefix) - 1;
    salt_input[salt_length++] = 0;
    memcpy(salt_input + salt_length, "salt", 4); salt_length += 4;
    salt_input[salt_length++] = 0;
    memcpy(salt_input + salt_length, session.client_random, 32); salt_length += 32;
    memcpy(salt_input + salt_length, session.device_random, 32); salt_length += 32;
    bool okay = steadkey_sha256(transcript, length, transcript_hash) == STEADKEY_OK &&
                steadkey_sha256(salt_input, salt_length, salt) == STEADKEY_OK;
    if (okay) {
        memcpy(session.transcript_hash, transcript_hash, sizeof(transcript_hash));
        okay = derive_label(salt, shared_secret, transcript_hash, "sid", session.record.session_id, 16) &&
               derive_label(salt, shared_secret, transcript_hash, "key c2d", session.rx_key, sizeof(session.rx_key)) &&
               derive_label(salt, shared_secret, transcript_hash, "key d2c", session.tx_key, sizeof(session.tx_key)) &&
               derive_label(salt, shared_secret, transcript_hash, "iv c2d", session.rx_iv, 12) &&
               derive_label(salt, shared_secret, transcript_hash, "iv d2c", session.tx_iv, 12) &&
               derive_label(salt, shared_secret, transcript_hash, "finished c", session.client_finished_key, 32) &&
               derive_label(salt, shared_secret, transcript_hash, "finished d", session.device_finished_key, 32);
    }
    mbedtls_platform_zeroize(transcript, sizeof(transcript));
    mbedtls_platform_zeroize(transcript_hash, sizeof(transcript_hash));
    mbedtls_platform_zeroize(salt_input, sizeof(salt_input));
    mbedtls_platform_zeroize(salt, sizeof(salt));
    return okay;
}

bool steadkey_private_handshake_begin(const steadkey_private_link *link,
                                     const uint8_t client_random[32], const uint8_t client_public[65],
                                     const uint8_t client_kem_public[STEADKEY_MLKEM768_PK_BYTES],
                                     uint8_t device_random[32], uint8_t device_public[65],
                                     uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES], uint8_t session_id[16])
{
    consume_disconnect();
    if (!link->carrier || !client_random || !client_public || !client_kem_public ||
        !device_random || !device_public || !kem_ciphertext || !session_id || client_public[0] != 4) return false;
    uint8_t kem_hash[32];
    if (steadkey_sha256(client_kem_public, STEADKEY_MLKEM768_PK_BYTES, kem_hash) != STEADKEY_OK) return false;
    uint32_t connection = link_connection(link->carrier, link->connection);
    uint32_t generation = link->generation;
    if (session.active && platform_time_us() < session.expires_at) {
        bool same_owner = owner_matches(link);
        if (same_owner && !memcmp(session.client_random, client_random, 32) &&
            !memcmp(session.client_public, client_public, 65) &&
            !memcmp(session.client_kem_hash, kem_hash, 32)) {
            memcpy(device_random, session.device_random, 32);
            memcpy(device_public, session.device_public, 65);
            memcpy(kem_ciphertext, session.kem_ciphertext, STEADKEY_MLKEM768_CT_BYTES);
            memcpy(session_id, session.record.session_id, 16);
            return true;
        }
        if (!same_owner) return false;
    }
    clear_session();
    owner_publish(connection, generation);
    session.active = true;
    session.connection = connection;
    session.generation = generation;
    memcpy(session.peer, link->peer, sizeof(session.peer));
    session.expires_at = platform_time_us() +
                         (int64_t)STEADKEY_PRIVATE_PENDING_HANDSHAKE_MAX_SECONDS * 1000000;
    steadkey_p256_key key = {0};
    uint8_t shared_secret[64];
    steadkey_result status = steadkey_p256_key_generate(&key, STEADKEY_P256_DERIVE);
    if (!status) status = steadkey_p256_key_public(&key, session.device_public);
    if (!status) status = steadkey_p256_key_agree(&key, client_public, shared_secret);
    steadkey_p256_key_clear(&key);
    if (!status) status = steadkey_mlkem768_encaps(session.kem_ciphertext, shared_secret + 32, client_kem_public);
    if (!status) status = steadkey_sha256(session.kem_ciphertext, STEADKEY_MLKEM768_CT_BYTES, session.kem_ct_hash);
    if (status != STEADKEY_OK ||
        random_bytes(session.device_random, sizeof(session.device_random)) != STEADKEY_OK) {
        mbedtls_platform_zeroize(shared_secret, sizeof(shared_secret));
        clear_session();
        return false;
    }
    memcpy(session.client_random, client_random, 32);
    memcpy(session.client_public, client_public, 65);
    memcpy(session.client_kem_hash, kem_hash, 32);
    bool okay = derive_keys(shared_secret);
    mbedtls_platform_zeroize(shared_secret, sizeof(shared_secret));
    if (!okay || !owner_is_connected(connection, generation)) {
        clear_session();
        return false;
    }
    memcpy(device_random, session.device_random, 32);
    memcpy(device_public, session.device_public, 65);
    memcpy(kem_ciphertext, session.kem_ciphertext, STEADKEY_MLKEM768_CT_BYTES);
    memcpy(session_id, session.record.session_id, 16);
    return true;
}

bool steadkey_private_handshake_finish(const steadkey_private_link *link,
                                      const uint8_t session_id[16], const uint8_t proof[32],
                                      uint8_t device_proof[32])
{
    consume_disconnect();
    if (!owner_matches(link) || !session_id || !proof ||
        mbedtls_ct_memcmp(session.record.session_id, session_id, 16)) return false;
    uint8_t expected[32];
    bool okay = steadkey_hmac(STEADKEY_HASH_SHA256, session.client_finished_key, 32,
                            session.transcript_hash, 32, expected) == STEADKEY_OK &&
                !mbedtls_ct_memcmp(expected, proof, sizeof(expected));
    if (okay && !session.record.ready) {
        okay = steadkey_hmac(STEADKEY_HASH_SHA256, session.device_finished_key, 32,
                            session.transcript_hash, 32, session.device_proof) == STEADKEY_OK;
        if (okay) {
            session.record.ready = true;
            session.expires_at = platform_time_us() + (int64_t)STEADKEY_PRIVATE_SESSION_MAX_SECONDS * 1000000;
        }
    }
    if (okay) memcpy(device_proof, session.device_proof, 32);
    mbedtls_platform_zeroize(expected, sizeof(expected));
    return okay;
}

bool steadkey_private_session_binding(const steadkey_private_link *link, uint8_t session_id[16])
{
    if (!link || !session_id || !owner_matches(link) || !steadkey_private_session_is_current(session.record.session_id))
        return false;
    memcpy(session_id, session.record.session_id, sizeof(session.record.session_id));
    return true;
}

void steadkey_private_disconnect(uint8_t carrier, uint16_t connection, uint32_t generation)
{
    platform_private_link_lock();
    if (steadkey_private_owner_is(&owner_state, link_connection(carrier, connection), generation) &&
        !owner_state.disconnected) disconnected_at = platform_time_us();
    steadkey_private_owner_disconnect(&owner_state, link_connection(carrier, connection), generation);
    platform_private_link_unlock();
}

bool steadkey_private_auth_plain_operation(const char *operation)
{
    return !strcmp(operation, STEADKEY_PRIVATE_OP_DEVICE_HELLO) ||
           !strcmp(operation, STEADKEY_PRIVATE_OP_HANDSHAKE_BEGIN) ||
           !strcmp(operation, STEADKEY_PRIVATE_OP_HANDSHAKE_FINISH);
}


static bool crypt_record(bool outgoing,
    const uint8_t *header, size_t header_length, const uint8_t *input, size_t length,
    uint8_t *output, size_t capacity)
{
    if (!session.record.ready) return false;
    uint8_t nonce[12];
    memcpy(nonce, outgoing ? session.tx_iv : session.rx_iv, sizeof(nonce));
    const uint64_t sequence = outgoing ? session.record.tx_next : session.record.rx_next;
    for (size_t i = 0; i < 8; ++i) nonce[11 - i] ^= (uint8_t)(sequence >> (8 * i));
    const uint8_t *key = outgoing ? session.tx_key : session.rx_key;
    const steadkey_result result = steadkey_gcm_key(outgoing, key, sizeof(session.tx_key), nonce,
        header, header_length, input, length, output, capacity);
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    return result == STEADKEY_OK;
}


steadkey_private_rx_result steadkey_private_auth_receive_record(const uint8_t session_id[16], uint64_t sequence,
    const uint8_t *record, size_t length, size_t header_length, uint8_t *output, size_t capacity,
    const uint8_t **retry, size_t *retry_length)
{
    if (header_length >= length || !session.record.ready || mbedtls_ct_memcmp(session_id, session.record.session_id, 16) ||
        sequence >= STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION) return STEADKEY_ERR_PRIVATE_RECORD_REJECTED;

    uint8_t digest[32];
    if (steadkey_sha256(record, length, digest) != STEADKEY_OK) return STEADKEY_ERR_PRIVATE_RECORD_REJECTED;
    if (session.record.has_last_request && sequence == session.record.last_rx_sequence &&
        !mbedtls_ct_memcmp(digest, session.record.last_rx_hash, sizeof(digest))) {
        *retry = session.record.last_response;
        *retry_length = session.record.last_response_length;
        return STEADKEY_PRIVATE_RX_DUPLICATE;
    }
    if (sequence != session.record.rx_next ||
        !crypt_record(false, record, header_length, record + header_length, length - header_length,
                      output, capacity)) return STEADKEY_ERR_PRIVATE_RECORD_REJECTED;

    memcpy(session.record.last_rx_hash, digest, sizeof(digest));
    session.record.last_rx_sequence = sequence;
    session.record.has_last_request = true;
    ++session.record.rx_next;
    mbedtls_platform_zeroize(session.record.last_response, session.record.last_response_length);
    session.record.last_response_length = 0;
    return STEADKEY_PRIVATE_RX_ACCEPTED;
}

bool steadkey_private_auth_begin_message(uint32_t id)
{
    if (id <= session.record.last_message_id) return false;
    session.record.last_message_id = id;
    return true;
}

bool steadkey_private_auth_can_send(const steadkey_private_link *link, size_t count)
{
    return owner_matches(link) && session.record.ready &&
           count <= STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION - session.record.tx_next;
}

bool steadkey_private_auth_send_header(const steadkey_private_link *link, uint8_t session_id[16], uint64_t *sequence)
{
    if (!steadkey_private_auth_can_send(link, 1) || !steadkey_private_auth_record_connected(link)) return false;
    memcpy(session_id, session.record.session_id, sizeof(session.record.session_id));
    *sequence = session.record.tx_next;
    return true;
}

bool steadkey_private_auth_seal_response(uint8_t *record, size_t capacity, size_t header_length,
    const uint8_t *plaintext, size_t length, bool cache_single_record)
{
    if (header_length > capacity || length > capacity - header_length ||
        STEADKEY_PRIVATE_TAG_BYTES > capacity - header_length - length ||
        (cache_single_record && header_length + length + STEADKEY_PRIVATE_TAG_BYTES >
            sizeof(session.record.last_response)) ||
        session.record.tx_next >= STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION) return false;
    if (!crypt_record(true, record, header_length, plaintext, length,
                      record + header_length, capacity - header_length)) return false;
    ++session.record.tx_next;
    if (cache_single_record) {
        session.record.last_response_length = header_length + length + STEADKEY_PRIVATE_TAG_BYTES;
        memcpy(session.record.last_response, record, session.record.last_response_length);
    }
    return true;
}
