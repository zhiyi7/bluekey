#include "protocol/item_wire.h"
#include <string.h>

#define BIT(n) (UINT64_C(1) << (n))

bool steadkey_item_wire_id(cbor_item field, vault_entry_id *id)
{
    if (!cbor_bytes_of(field, STEADKEY_ITEM_WIRE_ID) || field.data[STEADKEY_ITEM_WIRE_ID - 1]) return false;
    memcpy(id->bytes, field.data, sizeof(id->bytes));
    for (size_t i = 0; i < sizeof(id->bytes); ++i) {
        const unsigned c = id->bytes[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

void steadkey_item_write_id(cbor_writer *writer, const vault_entry_id *id)
{
    uint8_t wire[STEADKEY_ITEM_WIRE_ID] = {0};
    memcpy(wire, id->bytes, sizeof(id->bytes));
    cbor_bytes(writer, wire, sizeof(wire));
}

static bool shape(cbor_item map, uint64_t allowed, uint64_t required)
{
    if (map.type != 5) return false;
    cbor_reader reader = cbor_children(map);
    uint64_t seen = 0;
    for (size_t i = 0; i < map.value; ++i) {
        cbor_item k, v;
        if (!cbor_read(&reader, &k) || !cbor_read(&reader, &v) || k.type != 0 ||
            k.value >= 64 || !(allowed & BIT(k.value)) || (seen & BIT(k.value))) return false;
        seen |= BIT(k.value);
    }
    return (seen & required) == required;
}

static bool text(cbor_item item, size_t max, vault_text_view *out)
{
    if (!item.encoded) { *out = (vault_text_view){0}; return true; }
    if (item.type != 3 || item.length > max || !cbor_valid_utf8(item.data, item.length)) return false;
    *out = (vault_text_view){item.data, item.length};
    return true;
}

static bool integer(cbor_item item, uint64_t max)
{
    return item.encoded && item.type == 0 && item.value <= max;
}

static bool login_fields(cbor_item fields, login_item_data *out)
{
    const uint64_t required = BIT(11)|BIT(12)|BIT(15)|BIT(16);
    if (!shape(fields, required|BIT(5)|BIT(10)|BIT(13), required) ||
        !text(cbor_key(fields, 5), 128, &out->title) ||
        !text(cbor_key(fields, 10), 1024, &out->username) ||
        !text(cbor_key(fields, 11), 1024, &out->password) ||
        !text(cbor_key(fields, 13), 1024, &out->notes)) return false;
    const cbor_item targets = cbor_key(fields, 12), tags = cbor_key(fields, 15), extra = cbor_key(fields, 16);
    if (targets.type != 4 || targets.value > 8 || tags.type != 4 || tags.value > 16 ||
        extra.type != 4 || extra.value > 16) return false;
    out->target_count = targets.value;
    out->tag_count = tags.value;
    out->extra_count = extra.value;
    cbor_reader scan = cbor_children(targets);
    for (size_t i = 0; i < targets.value; ++i) {
        cbor_item row;
        if (!cbor_read(&scan, &row) || !shape(row, 30, 22)) return false;
        const cbor_item kind = cbor_key(row, 1), mode = cbor_key(row, 4);
        login_item_target *out_row = &out->targets[i];
        if (!integer(kind, LOGIN_TARGET_LINK_ONLY) || !integer(mode, LOGIN_MATCH_NEVER_FILL) ||
            !text(cbor_key(row, 2), 2048, &out_row->reference) || !text(cbor_key(row, 3), 64, &out_row->label))
            return false;
        out_row->kind = kind.value;
        out_row->mode = mode.value;
    }
    scan = cbor_children(tags);
    for (size_t i = 0; i < tags.value; ++i) {
        cbor_item row;
        if (!cbor_read(&scan, &row) || !text(row, 64, &out->tags[i])) return false;
    }
    scan = cbor_children(extra);
    for (size_t i = 0; i < extra.value; ++i) {
        cbor_item row;
        if (!cbor_read(&scan, &row) || !shape(row, 14, 14)) return false;
        const cbor_item kind = cbor_key(row, 1);
        if (!integer(kind, LOGIN_FIELD_DATE) ||
            !text(cbor_key(row, 2), 64, &out->extra[i].label) ||
            !text(cbor_key(row, 3), 1024, &out->extra[i].value)) return false;
        /* Wire enums predate the native record enum. */
        out->extra[i].kind = kind.value == 3 ? LOGIN_FIELD_URL :
            kind.value == 4 ? LOGIN_FIELD_PHONE : (login_field_kind)kind.value;
    }
    return true;
}

static bool card_fields(cbor_item fields, card_item_data *out)
{
    if (!shape(fields, BIT(5)|BIT(20)|BIT(21)|BIT(22)|BIT(23)|BIT(24)|BIT(25)|BIT(26), BIT(22)) ||
        !text(cbor_key(fields, 5), CARD_TITLE_MAX, &out->title) ||
        !text(cbor_key(fields, 20), 128, &out->cardholder) ||
        !text(cbor_key(fields, 21), CARD_NETWORK_MAX, &out->network) ||
        !text(cbor_key(fields, 22), 24, &out->number) ||
        !text(cbor_key(fields, 24), 6, &out->cvv) ||
        !text(cbor_key(fields, 25), 128, &out->issuer) ||
        !text(cbor_key(fields, 26), 1024, &out->notes)) return false;
    const cbor_item expiry = cbor_key(fields, 23);
    if (expiry.encoded) {
        const cbor_item year = cbor_key(expiry, 1), month = cbor_key(expiry, 2);
        if (!shape(expiry, 6, 6) || !integer(year, 9999) || !integer(month, 12)) return false;
        out->has_expiry = true;
        out->expiry_year = year.value;
        out->expiry_month = month.value;
    }
    return true;
}

bool steadkey_item_decode_fields(uint8_t kind, cbor_item fields, steadkey_wire_item *out)
{
    if (kind == STEADKEY_ITEM_LOGIN) return login_fields(fields, &out->login);
    if (kind == STEADKEY_ITEM_CARD) return card_fields(fields, &out->card);
    if (kind != STEADKEY_ITEM_NOTE) return false;
    return shape(fields, BIT(5)|BIT(30)|BIT(31), BIT(30)|BIT(31)) &&
        integer(cbor_key(fields, 30), NOTE_FORMAT_PLAIN_TEXT) &&
        text(cbor_key(fields, 5), NOTE_TITLE_MAX, &out->note.title) &&
        text(cbor_key(fields, 31), NOTE_BODY_MAX, &out->note.body);
}

static void write_text(cbor_writer *writer, int key, vault_text_view value)
{
    if (!value.bytes) return;
    cbor_int(writer, key);
    cbor_text_bytes(writer, value.bytes, value.length);
}

static size_t have(vault_text_view v) { return v.bytes != NULL; }

void steadkey_item_write_fields(cbor_writer *w, uint8_t kind, const steadkey_wire_item *item,
    const vault_entry_id *id, uint32_t revision)
{
    size_t n = id ? 4 : 0;
    if (kind == STEADKEY_ITEM_LOGIN) {
        const login_item_data *r = &item->login;
        n += 4 + have(r->title) + have(r->username) + have(r->notes);
    } else if (kind == STEADKEY_ITEM_CARD) {
        const card_item_data *r = &item->card;
        n += 1 + have(r->title) + have(r->cardholder) + have(r->network) + r->has_expiry +
            have(r->cvv) + have(r->issuer) + have(r->notes);
    } else if (kind == STEADKEY_ITEM_NOTE) n += 2 + have(item->note.title);
    else { w->bad = true; return; }
    cbor_head(w, 5, n);
    if (id) {
        cbor_int(w, 1); steadkey_item_write_id(w, id);
        cbor_int(w, 2); cbor_int(w, kind);
        cbor_int(w, 3); cbor_int(w, 1);
        cbor_int(w, 4); cbor_head(w, 0, revision);
    }
    if (kind == STEADKEY_ITEM_LOGIN) {
        const login_item_data *r = &item->login;
        write_text(w, 5, r->title); write_text(w, 10, r->username); write_text(w, 11, r->password);
        cbor_int(w, 12); cbor_head(w, 4, r->target_count);
        for (size_t i = 0; i < r->target_count; ++i) {
            const login_item_target *t = &r->targets[i];
            cbor_head(w, 5, 3 + have(t->label));
            cbor_int(w, 1); cbor_int(w, t->kind);
            write_text(w, 2, t->reference);
            write_text(w, 3, t->label);
            cbor_int(w, 4); cbor_int(w, t->mode);
        }
        write_text(w, 13, r->notes);
        cbor_int(w, 15); cbor_head(w, 4, r->tag_count);
        for (size_t i = 0; i < r->tag_count; ++i) cbor_text_bytes(w, r->tags[i].bytes, r->tags[i].length);
        cbor_int(w, 16); cbor_head(w, 4, r->extra_count);
        for (size_t i = 0; i < r->extra_count; ++i) {
            const login_item_field *e = &r->extra[i];
            cbor_head(w, 5, 3);
            cbor_int(w, 1);
            cbor_int(w, e->kind == LOGIN_FIELD_URL ? 3 : e->kind == LOGIN_FIELD_PHONE ? 4 : e->kind);
            write_text(w, 2, e->label); write_text(w, 3, e->value);
        }
    } else if (kind == STEADKEY_ITEM_CARD) {
        const card_item_data *r = &item->card;
        write_text(w, 5, r->title); write_text(w, 20, r->cardholder); write_text(w, 21, r->network);
        write_text(w, 22, r->number);
        if (r->has_expiry) {
            cbor_int(w, 23); cbor_head(w, 5, 2);
            cbor_int(w, 1); cbor_int(w, r->expiry_year);
            cbor_int(w, 2); cbor_int(w, r->expiry_month);
        }
        write_text(w, 24, r->cvv); write_text(w, 25, r->issuer); write_text(w, 26, r->notes);
    } else {
        write_text(w, 5, item->note.title);
        cbor_int(w, 30); cbor_int(w, item->note.format);
        write_text(w, 31, item->note.body);
    }
}
