#pragma once
#include "protocol/cbor.h"
#include "usecase/login.h"
#include "usecase/card.h"
#include "usecase/note.h"

enum { STEADKEY_ITEM_LOGIN = 1, STEADKEY_ITEM_CARD, STEADKEY_ITEM_NOTE, STEADKEY_ITEM_WIRE_ID = 16 };
typedef union {
    login_item_data login;
    card_item_data card;
    note_item_data note;
} steadkey_wire_item;

bool steadkey_item_wire_id(cbor_item field, vault_entry_id *id);
void steadkey_item_write_id(cbor_writer *writer, const vault_entry_id *id);
bool steadkey_item_decode_fields(uint8_t kind, cbor_item fields, steadkey_wire_item *out);
void steadkey_item_write_fields(cbor_writer *writer, uint8_t kind, const steadkey_wire_item *row,
    const vault_entry_id *id, uint32_t revision);
