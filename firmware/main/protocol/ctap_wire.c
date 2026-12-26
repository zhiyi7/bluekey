#include "protocol/steadkey_status.h"
#include "ctap_wire.h"

#include <string.h>

ctap_body_kind ctap_command_body(uint8_t command, bool usb_fido)
{
    switch (command) {
    case 4:
    case CTAP_GET_NEXT_ASSERTION:
        return CTAP_BODY_EMPTY;
    case 7:
    case CTAP_AUTHENTICATOR_SELECTION:
        return usb_fido ? CTAP_BODY_EMPTY : CTAP_BODY_UNSUPPORTED;
    case CTAP_LARGE_BLOBS:
    case CTAP_AUTHENTICATOR_CONFIG:
        return usb_fido ? CTAP_BODY_MAP : CTAP_BODY_UNSUPPORTED;
    case 1:
    case 2:
    case 6:
    case CTAP_CREDENTIAL_MANAGEMENT:
    case CTAP_MAC_CATALOG:
    case CTAP_MAC_RESUME:
        return CTAP_BODY_MAP;
    default:
        return CTAP_BODY_UNSUPPORTED;
    }
}

bool ctap_parse_map(const uint8_t *message, size_t length, cbor_item *args)
{
    return length && cbor_parse(message + 1, length - 1, args) && args->type == 5;
}

uint8_t ctap_wire_decode_mac_catalog(cbor_item args, size_t rp_max, uint16_t capacity,
                                    ctap_wire_mac_catalog_request *out)
{
    const cbor_item rp = cbor_key(args, 1), start = cbor_key(args, 2), proof = cbor_key(args, 3);
    const cbor_item revision = cbor_key(args, 4);
    if (!start.data || !proof.data || !revision.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if ((rp.data && (rp.type != 3 || !rp.length || rp.length > rp_max)) ||
        start.type != 0 || start.value > capacity ||
        revision.type != 0 || revision.value > UINT32_MAX) return STEADKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    *out = (ctap_wire_mac_catalog_request){
        .rp = rp.data, .rp_length = rp.length, .start = (uint16_t)start.value,
        .revision = (uint32_t)revision.value,
        .proof = proof.type == 2 ? proof.data : NULL, .proof_length = proof.length,
    };
    return STEADKEY_CTAP_STATUS_OK;
}

void ctap_wire_cose_key(cbor_writer *writer, int algorithm, const uint8_t *public_key)
{
    if (algorithm == -8 || algorithm == -19) {
        cbor_head(writer, 5, 4);
        cbor_int(writer, 1); cbor_int(writer, 1);
        cbor_int(writer, 3); cbor_int(writer, algorithm);
        cbor_int(writer, -1); cbor_int(writer, 6);
        cbor_int(writer, -2); cbor_bytes(writer, public_key + 1, 32);
        return;
    }
    cbor_head(writer, 5, 5);
    cbor_int(writer, 1); cbor_int(writer, 2);
    cbor_int(writer, 3); cbor_int(writer, algorithm);
    const size_t width = algorithm == -35 ? 48 : 32;
    cbor_int(writer, -1); cbor_int(writer, algorithm == -35 ? 2 : 1);
    cbor_int(writer, -2); cbor_bytes(writer, public_key + 1, width);
    cbor_int(writer, -3); cbor_bytes(writer, public_key + 1 + width, width);
}

static const int cose_algorithms[] = {-7, -8, -9, -19, -35};
enum { ALGORITHM_COUNT = sizeof(cose_algorithms) / sizeof(cose_algorithms[0]) };

static int ctap_wire_select_algorithm(cbor_item parameters)
{
    cbor_reader reader = cbor_children(parameters);
    cbor_item parameter;
    while (cbor_read(&reader, &parameter)) {
        if (!cbor_text_is(cbor_field(parameter, "type"), "public-key")) continue;
        const cbor_item alg = cbor_field(parameter, "alg");
        for (size_t i = 0; i < ALGORITHM_COUNT; ++i)
            if (cbor_int_is(alg, cose_algorithms[i])) return cose_algorithms[i];
    }
    return 0;
}

void ctap_wire_write_auth_header(uint8_t *auth_data, const uint8_t rp_hash[32], uint8_t flags)
{
    memcpy(auth_data, rp_hash, 32);
    auth_data[32] = flags;
    /* FIDO2 does not maintain a signature counter; the wire field is required. */
    memset(auth_data + 33, 0, 4);
}

bool ctap_wire_decode_agreement(cbor_item peer, uint8_t encoded[65])
{
    if (peer.type != 5 || !cbor_int_is(cbor_key(peer, 1), 2) ||
        !cbor_int_is(cbor_key(peer, 3), -25) || !cbor_int_is(cbor_key(peer, -1), 1)) return false;
    const cbor_item x = cbor_key(peer, -2), y = cbor_key(peer, -3);
    if (x.type != 2 || x.length != 32 || y.type != 2 || y.length != 32) return false;
    encoded[0] = 4;
    memcpy(encoded + 1, x.data, 32);
    memcpy(encoded + 33, y.data, 32);
    return true;
}

static size_t append_auth_parameters(uint8_t *out, size_t capacity, size_t prefix, cbor_item params)
{
    if (!params.data) return prefix;
    if (params.type != 5 || params.encoded_length > capacity - prefix) return 0;
    memcpy(out + prefix, params.encoded, params.encoded_length);
    return prefix + params.encoded_length;
}

size_t ctap_wire_cm_auth_message(uint8_t out[CTAP_CM_AUTH_MESSAGE_MAX], uint8_t subcommand, cbor_item params)
{
    out[0] = subcommand;
    return append_auth_parameters(out, CTAP_CM_AUTH_MESSAGE_MAX, 1, params);
}

size_t ctap_wire_config_auth_message(uint8_t out[CTAP_CONFIG_AUTH_MESSAGE_MAX], uint8_t subcommand, cbor_item params)
{
    memset(out, 0xff, 32);
    out[32] = CTAP_AUTHENTICATOR_CONFIG;
    out[33] = subcommand;
    return append_auth_parameters(out, CTAP_CONFIG_AUTH_MESSAGE_MAX, 34, params);
}

void ctap_wire_large_blob_auth_message(uint8_t out[CTAP_LARGE_BLOB_AUTH_MESSAGE_BYTES],
    uint32_t offset, const uint8_t digest[32])
{
    memset(out, 0xff, 32);
    out[32] = CTAP_LARGE_BLOBS;
    out[33] = 0;
    for (unsigned i = 0; i < 4; i++) out[34 + i] = (uint8_t)(offset >> (8 * i));
    memcpy(out + 38, digest, 32);
}

void ctap_wire_mac_catalog_auth_message(uint8_t out[CTAP_MAC_CATALOG_AUTH_MESSAGE_BYTES],
    uint16_t start, uint32_t revision, const uint8_t *rp_digest)
{
    out[0] = 0x40;
    out[1] = rp_digest != NULL;
    out[2] = (uint8_t)(start >> 8);
    out[3] = (uint8_t)start;
    for (unsigned i = 0; i < 4; i++) out[4 + i] = (uint8_t)(revision >> (24 - 8 * i));
    if (rp_digest) memcpy(out + 8, rp_digest, 32);
    else memset(out + 8, 0, 32);
}

static const uint8_t aaguid[16] = {
    0x68, 0x85, 0xe1, 0x2d, 0x55, 0x9c, 0x49, 0xcb, 0xab, 0x95, 0x2b, 0x3d, 0x37, 0x43, 0x8f, 0x01
};

void ctap_wire_write_info(cbor_writer *writer, const ctap_wire_info *info)
{
    const bool standard_fido = info->standard_fido, standard_pin = standard_fido || info->usb;
    const bool button_only = info->button_only, has_ppuat_info = info->enc_identifier != NULL;
    const bool usb_u2f = info->usb && info->u2f_enabled;
    cbor_head(writer, 5, 7 + standard_pin + 9 * info->usb + 2 * has_ppuat_info);
    cbor_int(writer, 1); cbor_head(writer, 4, (info->usb ? 3 : 2) + usb_u2f);
    if (usb_u2f) cbor_text(writer, "U2F_V2");
    cbor_text(writer, "FIDO_2_0"); cbor_text(writer, "FIDO_2_1");
    if (info->usb) cbor_text(writer, "FIDO_2_3");
    if (standard_pin) {
        cbor_int(writer, 2); cbor_head(writer, 4, info->usb ? 6 : 3);
        cbor_text(writer, "credProtect"); cbor_text(writer, "hmac-secret");
        cbor_text(writer, "hmac-secret-mc");
        if (info->usb) {
            cbor_text(writer, "credBlob"); cbor_text(writer, "largeBlobKey"); cbor_text(writer, "minPinLength");
        }
    }
    cbor_int(writer, 3); cbor_bytes(writer, aaguid, sizeof(aaguid));
    bool report_client_pin = !button_only || info->usb;
    cbor_int(writer, 4); cbor_head(writer, 5, 3 + standard_fido + report_client_pin + 6 * info->usb);
    cbor_text(writer, "rk"); cbor_bool(writer, true);
    cbor_text(writer, "up"); cbor_bool(writer, true);
    if (standard_fido || info->usb) {
        cbor_text(writer, "alwaysUv"); cbor_bool(writer, info->usb ? info->force_always_uv : !button_only);
    }
    cbor_text(writer, "credMgmt"); cbor_bool(writer, true);
    if (info->usb) {
        cbor_text(writer, "authnrCfg"); cbor_bool(writer, true);
    }
    // Windows offers the cached-PIN touch flow only when clientPin is absent.
    // Keep the legacy GetInfo shape while still accepting explicit ClientPIN 0x09.
    if (report_client_pin) {
        cbor_text(writer, "clientPin"); cbor_bool(writer, info->pin_set);
    }
    if (info->usb) {
        cbor_text(writer, "largeBlobs"); cbor_bool(writer, true);
        cbor_text(writer, "perCredMgmtRO"); cbor_bool(writer, true);
        cbor_text(writer, "pinUvAuthToken"); cbor_bool(writer, true);
        cbor_text(writer, "setMinPINLength"); cbor_bool(writer, true);
    }
    cbor_int(writer, 5); cbor_int(writer, CTAP_LIMIT);
    cbor_int(writer, 6); cbor_head(writer, 4, standard_pin ? 2 : 1);
    if (standard_pin) cbor_int(writer, 2);
    cbor_int(writer, 1);
    if (info->usb) {
        cbor_int(writer, 7); cbor_int(writer, 8);
        cbor_int(writer, 8); cbor_int(writer, 128);
    }
    cbor_int(writer, 9); cbor_head(writer, 4, 1); cbor_text(writer, info->usb ? "usb" : "ble");
    cbor_int(writer, 10); cbor_head(writer, 4, ALGORITHM_COUNT);
    for (size_t i = 0; i < ALGORITHM_COUNT; ++i) {
        cbor_head(writer, 5, 2);
        cbor_text(writer, "alg"); cbor_int(writer, cose_algorithms[i]);
        cbor_text(writer, "type"); cbor_text(writer, "public-key");
    }
    if (info->usb) {
        cbor_int(writer, 11); cbor_int(writer, info->large_blob_max);
        cbor_int(writer, 12); cbor_bool(writer, info->force_pin_change);
        cbor_int(writer, 13); cbor_int(writer, info->min_pin_length);
        cbor_int(writer, 14); cbor_int(writer, 0x00050800);
        cbor_int(writer, 15); cbor_int(writer, info->credential_blob_max);
        cbor_int(writer, 16); cbor_int(writer, 4);
        cbor_int(writer, 20); cbor_int(writer, info->credentials_remaining);
        if (has_ppuat_info) {
            cbor_int(writer, 25); cbor_bytes(writer, info->enc_identifier, 32);
            cbor_int(writer, 30); cbor_bytes(writer, info->enc_cred_store_state, 32);
        }
    }
}

uint8_t ctap_wire_decode_make_credential(cbor_item args, size_t rp_max, size_t blob_max, ctap_wire_make_request *out)
{
    cbor_item hash = cbor_key(args, 1), rp = cbor_field(cbor_key(args, 2), "id");
    cbor_item user_entity = cbor_key(args, 3), user = cbor_field(user_entity, "id");
    cbor_item name = cbor_field(user_entity, "name"), algorithms = cbor_key(args, 4);
    cbor_item exclude = cbor_key(args, 5), extensions = cbor_key(args, 6), options = cbor_key(args, 7);
    if (!hash.data || !rp.data || !user.data || !algorithms.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if (!cbor_bytes_of(hash, 32) || rp.type != 3 || !rp.length || rp.length > rp_max ||
        user.type != 2 || !user.length || user.length > 64 ||
        algorithms.type != 4 || (exclude.data && exclude.type != 4) ||
        (extensions.data && extensions.type != 5) || (options.data && options.type != 5)) return STEADKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    const int algorithm = ctap_wire_select_algorithm(algorithms);
    if (!algorithm) return STEADKEY_CTAP_STATUS_UNSUPPORTED_ALGORITHM;
    cbor_item up = cbor_field(options, "up");
    if (up.data) return STEADKEY_CTAP_STATUS_INVALID_OPTION;
    cbor_item uv = cbor_field(options, "uv");
    if (uv.data && cbor_flag(options, "uv")) return STEADKEY_CTAP_STATUS_UNSUPPORTED_OPTION;
    cbor_item protection = cbor_field(extensions, "credProtect");
    cbor_item hmac_secret = cbor_field(extensions, "hmac-secret");
    cbor_item hmac_mc = cbor_field(extensions, "hmac-secret-mc");
    cbor_item cred_blob = cbor_field(extensions, "credBlob");
    cbor_item large_blob_ext = cbor_field(extensions, "largeBlobKey");
    cbor_item min_pin_ext = cbor_field(extensions, "minPinLength");
    if (protection.data && (protection.type != 0 || protection.value < 1 || protection.value > 3))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (hmac_secret.data && (hmac_secret.type != 7 || hmac_secret.value < 20 || hmac_secret.value > 21))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (hmac_mc.data && hmac_mc.type != 5)
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (cred_blob.data && cred_blob.type != 2) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (large_blob_ext.data && (large_blob_ext.type != 7 || large_blob_ext.value < 20 || large_blob_ext.value > 21))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (min_pin_ext.data && (min_pin_ext.type != 7 || min_pin_ext.value < 20 || min_pin_ext.value > 21))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    bool rk_enabled = cbor_flag(options, "rk");
    bool hmac_enabled = cbor_flag(extensions, "hmac-secret");
    bool large_blob_enabled = cbor_flag(extensions, "largeBlobKey");
    if (large_blob_enabled && !rk_enabled) return STEADKEY_CTAP_STATUS_INVALID_OPTION;
    bool cred_blob_ok = cred_blob.data && cred_blob.length > 0 && cred_blob.length <= blob_max;
    bool min_pin_requested = cbor_flag(extensions, "minPinLength");
    *out = (ctap_wire_make_request){
        .hash = hash, .rp = rp, .user = user, .name = name, .exclude = exclude,
        .auth = cbor_key(args, 8), .protocol = cbor_key(args, 9),
        .protection = protection, .cred_blob = cred_blob,
        .hmac_mc = hmac_enabled ? hmac_mc : (cbor_item){0},
        .algorithm = algorithm, .resident = rk_enabled,
        .hmac_secret = hmac_enabled, .large_blob_key = large_blob_enabled,
        .cred_blob_ok = cred_blob_ok, .min_pin_requested = min_pin_requested,
    };
    return STEADKEY_CTAP_STATUS_OK;
}

void ctap_wire_write_make_response(cbor_writer *writer, const ctap_wire_make_request *request,
    const uint8_t rp_hash[32], uint8_t backup_flags, const uint8_t *id, size_t id_length,
    const uint8_t *public_key, uint8_t min_pin, const uint8_t *large_blob_key,
    const uint8_t *hmac_mc, size_t hmac_mc_length)
{
    uint8_t auth_data[480];
    const bool has_hmac_mc = hmac_mc && hmac_mc_length;
    const size_t ext_count = (request->cred_blob.data != NULL) + (request->protection.data != NULL) +
                             request->hmac_secret + (min_pin != 0) + has_hmac_mc;
    const uint8_t flags = 0x45 | backup_flags | (ext_count ? 0x80 : 0);
    if (id_length > sizeof(auth_data) - 55) { writer->bad = true; return; }
    ctap_wire_write_auth_header(auth_data, rp_hash, flags);
    memcpy(auth_data + 37, aaguid, sizeof(aaguid));
    auth_data[53] = (uint8_t)(id_length >> 8);
    auth_data[54] = (uint8_t)id_length;
    memcpy(auth_data + 55, id, id_length);
    cbor_writer key = {.data = auth_data, .capacity = sizeof(auth_data), .length = 55 + id_length};
    ctap_wire_cose_key(&key, request->algorithm ? request->algorithm : -7, public_key);
    if (ext_count) {
        cbor_head(&key, 5, ext_count);
        if (request->cred_blob.data) { cbor_text(&key, "credBlob"); cbor_bool(&key, request->cred_blob_ok); }
        if (request->protection.data) { cbor_text(&key, "credProtect"); cbor_int(&key, request->protection.value); }
        if (request->hmac_secret) { cbor_text(&key, "hmac-secret"); cbor_bool(&key, true); }
        if (min_pin) { cbor_text(&key, "minPinLength"); cbor_int(&key, min_pin); }
        if (has_hmac_mc) { cbor_text(&key, "hmac-secret-mc"); cbor_bytes(&key, hmac_mc, hmac_mc_length); }
    }
    if (key.bad) { writer->bad = true; return; }
    cbor_head(writer, 5, 3 + (large_blob_key != NULL));
    cbor_int(writer, 1); cbor_text(writer, "none");
    cbor_int(writer, 2); cbor_bytes(writer, auth_data, key.length);
    cbor_int(writer, 3); cbor_head(writer, 5, 0);
    if (large_blob_key) { cbor_int(writer, 5); cbor_bytes(writer, large_blob_key, 32); }
}

uint8_t ctap_wire_decode_get_assertion(cbor_item args, size_t rp_max, ctap_wire_assertion_request *out)
{
    cbor_item rp = cbor_key(args, 1), hash = cbor_key(args, 2), allow = cbor_key(args, 3);
    cbor_item extensions = cbor_key(args, 4), hmac_input = cbor_field(extensions, "hmac-secret");
    bool get_cred_blob = cbor_flag(extensions, "getCredBlob");
    bool want_large_blob_key = cbor_flag(extensions, "largeBlobKey");
    cbor_item options = cbor_key(args, 5), up = cbor_field(options, "up"), uv = cbor_field(options, "uv");
    bool touch = !up.data || cbor_flag(options, "up");
    if (!rp.data || !hash.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if (rp.type != 3 || !rp.length || rp.length > rp_max ||
        !cbor_bytes_of(hash, 32) || (allow.data && allow.type != 4) ||
        (extensions.data && extensions.type != 5) ||
        (options.data && options.type != 5) || (up.data && (up.type != 7 || up.value < 20 || up.value > 21)) ||
        (uv.data && (uv.type != 7 || uv.value < 20 || uv.value > 21))) return STEADKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    cbor_item auth = cbor_key(args, 6);
    *out = (ctap_wire_assertion_request){
        .rp = rp, .hash = hash, .allow = allow, .hmac_input = hmac_input,
        .auth = auth, .protocol = cbor_key(args, 7),
        .touch = touch, .uv = cbor_flag(options, "uv"),
        .get_cred_blob = get_cred_blob, .want_large_blob_key = want_large_blob_key,
    };
    return STEADKEY_CTAP_STATUS_OK;
}

bool ctap_wire_assertion_extension_valid(const ctap_wire_assertion_request *request, size_t max)
{
    const cbor_item item = request->hmac_input;
    return !item.data || (request->touch && item.type == 5 && item.encoded_length <= max);
}

void ctap_wire_write_assertion_response(cbor_writer *writer, const ctap_wire_assertion_response *response)
{
    const bool include_user = response->user != NULL, emit_lb_key = response->large_blob_key != NULL;
    const uint16_t count = response->count;
    cbor_head(writer, 5, 3 + include_user + (count > 1) + emit_lb_key);
    cbor_int(writer, 1); cbor_head(writer, 5, 2);
    cbor_text(writer, "id"); cbor_bytes(writer, response->id, response->id_length);
    cbor_text(writer, "type"); cbor_text(writer, "public-key");
    cbor_int(writer, 2); cbor_bytes(writer, response->auth_data, response->auth_data_length);
    cbor_int(writer, 3); cbor_bytes(writer, response->signature, response->signature_length);
    if (include_user) {
        bool has_name = response->name != NULL;
        cbor_int(writer, 4); cbor_head(writer, 5, has_name ? 2 : 1);
        cbor_text(writer, "id"); cbor_bytes(writer, response->user, response->user_length);
        if (has_name) {
            cbor_text(writer, "name"); cbor_text_bytes(writer, response->name, response->name_length);
        }
    }
    if (count > 1) {
        cbor_int(writer, 5); cbor_int(writer, count);
    }
    if (emit_lb_key) {
        cbor_int(writer, 7); cbor_bytes(writer, response->large_blob_key, 32);
    }
}

uint8_t ctap_wire_decode_pin(cbor_item args, bool mac_resume, bool management, bool standard_pin, ctap_wire_pin_request *out)
{
    const cbor_item version = cbor_key(args, 1), command = cbor_key(args, 2);
    if (!version.data || !command.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if ((!cbor_int_is(version, 1) && !(standard_pin && cbor_int_is(version, 2))) ||
        command.type != 0) return STEADKEY_CTAP_STATUS_INVALID_OPTION;
    if (mac_resume && command.value != 5 && command.value != 6) return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    if (command.value < 1 || (command.value > (mac_resume ? 6 : 5) &&
        (mac_resume || management || command.value != 9))) return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    const cbor_item peer = cbor_key(args, 3);
    if (command.value >= 3 && !peer.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    *out = (ctap_wire_pin_request){.protocol = (uint8_t)version.value, .command = (uint8_t)command.value,
        .peer = peer, .old_pin = cbor_key(args, 6), .new_pin = cbor_key(args, 5),
        .proof = cbor_key(args, 4), .permissions = cbor_key(args, 9), .rp = cbor_key(args, 10)};
    return STEADKEY_CTAP_STATUS_OK;
}

void ctap_wire_write_pin_retries(cbor_writer *writer, uint32_t retries)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 3); cbor_int(writer, retries);
}

void ctap_wire_write_pin_agreement(cbor_writer *writer, const uint8_t *public_key)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 1); ctap_wire_cose_key(writer, -25, public_key);
}

void ctap_wire_write_pin_token(cbor_writer *writer, const uint8_t *encrypted, size_t length)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 2); cbor_bytes(writer, encrypted, length);
}

uint8_t ctap_wire_decode_management(cbor_item args, ctap_wire_privileged_request *out)
{
    const cbor_item sub = cbor_key(args, 1);
    if (sub.type != 0 || !sub.data) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if (sub.value < 1 || sub.value > 7) return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    const cbor_item params = cbor_key(args, 2);
    if (params.data && params.type != 5) return STEADKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    const cbor_item hash = cbor_key(params, 1);
    if ((sub.value == 4 || hash.data) && !cbor_bytes_of(hash, 32))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    *out = (ctap_wire_privileged_request){.command = (uint8_t)sub.value, .params = params,
        .protocol = cbor_key(args, 3), .proof = cbor_key(args, 4)};
    return STEADKEY_CTAP_STATUS_OK;
}

uint8_t ctap_wire_decode_config(cbor_item args, ctap_wire_privileged_request *out)
{
    const cbor_item sub = cbor_key(args, 1), params = cbor_key(args, 2);
    if (!sub.data || sub.type != 0 || sub.value > UINT8_MAX) return STEADKEY_CTAP_STATUS_MISSING_PARAMETER;
    if (params.data && params.type != 5) return STEADKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    *out = (ctap_wire_privileged_request){.command = (uint8_t)sub.value, .params = params,
        .protocol = cbor_key(args, 3), .proof = cbor_key(args, 4)};
    return STEADKEY_CTAP_STATUS_OK;
}

bool ctap_wire_decode_descriptor(cbor_item descriptor, cbor_item *id)
{
    if (!cbor_text_is(cbor_field(descriptor, "type"), "public-key")) return false;
    *id = cbor_field(descriptor, "id");
    return true;
}

uint8_t ctap_wire_decode_user_update(cbor_item params, size_t max, cbor_item *id, cbor_item *name)
{
    const cbor_item user = cbor_key(params, 3);
    *id = cbor_field(user, "id");
    *name = cbor_field(user, "name");
    if (id->type != 2 || !id->length || id->length > max ||
        (name->data && (name->type != 3 || name->length > max))) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    return STEADKEY_CTAP_STATUS_OK;
}

void ctap_wire_write_cm_count(cbor_writer *writer, size_t resident, size_t remaining)
{
    cbor_head(writer, 5, 2);
    cbor_int(writer, 1); cbor_int(writer, resident);
    cbor_int(writer, 2); cbor_int(writer, remaining);
}

void ctap_wire_write_cm_rp(cbor_writer *writer, const char *rp, size_t length, const uint8_t digest[32],
    bool first, size_t total)
{
    cbor_head(writer, 5, first ? 3 : 2);
    cbor_int(writer, 3); cbor_head(writer, 5, 1);
    cbor_text(writer, "id"); cbor_text_bytes(writer, rp, length);
    cbor_int(writer, 4); cbor_bytes(writer, digest, 32);
    if (first) { cbor_int(writer, 5); cbor_int(writer, total); }
}

void ctap_wire_write_cm_credential(cbor_writer *writer, const uint8_t *user, size_t user_length,
    const uint8_t *name, size_t name_length, const uint8_t *id, size_t id_length, int algorithm,
    const uint8_t *point, bool first, size_t total, uint8_t protection, const uint8_t *blob_key)
{
    cbor_head(writer, 5, 4 + first + (blob_key != NULL));
    cbor_int(writer, 6); cbor_head(writer, 5, name_length ? 2 : 1);
    cbor_text(writer, "id"); cbor_bytes(writer, user, user_length);
    if (name_length) { cbor_text(writer, "name"); cbor_text_bytes(writer, name, name_length); }
    cbor_int(writer, 7); cbor_head(writer, 5, 2);
    cbor_text(writer, "id"); cbor_bytes(writer, id, id_length);
    cbor_text(writer, "type"); cbor_text(writer, "public-key");
    cbor_int(writer, 8); ctap_wire_cose_key(writer, algorithm, point);
    if (first) { cbor_int(writer, 9); cbor_int(writer, total); }
    cbor_int(writer, 10); cbor_int(writer, protection);
    if (blob_key) { cbor_int(writer, 11); cbor_bytes(writer, blob_key, 32); }
}

uint8_t ctap_wire_decode_large_blob(cbor_item args, size_t maximum, ctap_wire_blob_request *out)
{
    const cbor_item get = cbor_key(args, 1), set = cbor_key(args, 2), offset = cbor_key(args, 3);
    const cbor_item total = cbor_key(args, 4), proof = cbor_key(args, 5), protocol = cbor_key(args, 6);
    if ((get.data != NULL) == (set.data != NULL) || !offset.data || offset.type != 0)
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (get.data) {
        if (get.type != 0 || total.data || proof.data || protocol.data)
            return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    } else if (set.type != 2 || !set.length) {
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    }
    /* CTAP 2.1 §6.10 reserves 64 bytes for CBOR and authentication overhead. */
    if ((get.data ? get.value : set.length) > CTAP_LIMIT - 64)
        return STEADKEY_CTAP_STATUS_INVALID_LENGTH;
    if (offset.value > maximum) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (set.data) {
        if (!offset.value && total.data && total.type == 0 && total.value > maximum)
            return STEADKEY_CTAP_STATUS_LARGE_BLOB_STORAGE_FULL;
        if (offset.value ? total.data != NULL : !ctap_wire_blob_start_length(total, maximum))
            return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    }
    *out = (ctap_wire_blob_request){.offset = (uint32_t)offset.value, .get = get, .set = set,
        .total = total, .proof = proof, .protocol = protocol};
    return STEADKEY_CTAP_STATUS_OK;
}

bool ctap_wire_blob_start_length(cbor_item item, size_t maximum)
{
    return item.data && item.type == 0 && item.value >= 17 && item.value <= maximum;
}

void ctap_wire_write_blob_chunk(cbor_writer *writer, const uint8_t *bytes, size_t length)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 1); cbor_bytes(writer, bytes, length);
}

uint8_t ctap_wire_decode_hmac_secret(cbor_item input, ctap_wire_hmac_secret_request *out)
{
    const cbor_item peer = cbor_key(input, 1), encrypted = cbor_key(input, 2), proof = cbor_key(input, 3);
    const cbor_item version = cbor_key(input, 4);
    if (input.type != 5 || peer.type != 5 ||
        (version.data && !cbor_int_is(version, 1) && !cbor_int_is(version, 2))) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const uint8_t protocol = version.data ? (uint8_t)version.value : 1;
    const size_t iv = protocol == 2 ? 16 : 0;
    if (!cbor_bytes_of(proof, protocol == 2 ? 32 : 16)) return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    size_t salts;
    if (cbor_bytes_of(encrypted, 32 + iv)) salts = 32;
    else if (cbor_bytes_of(encrypted, 64 + iv)) salts = 64;
    else return STEADKEY_CTAP_STATUS_INVALID_LENGTH;
    *out = (ctap_wire_hmac_secret_request){.peer = peer, .encrypted = encrypted, .proof = proof,
        .protocol = protocol, .salt_length = salts};
    return STEADKEY_CTAP_STATUS_OK;
}

void ctap_wire_write_hmac_secret(cbor_writer *writer, const uint8_t *encrypted, size_t length)
{
    cbor_text(writer, "hmac-secret");
    cbor_bytes(writer, encrypted, length);
}
