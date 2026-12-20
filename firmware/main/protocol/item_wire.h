#pragma once
#include "protocol/cbor.h"
#include "usecase/login.h"
#include "usecase/card.h"
#include "usecase/note.h"

enum { BLUEKEY_ITEM_LOGIN = 1, BLUEKEY_ITEM_CARD, BLUEKEY_ITEM_NOTE, BLUEKEY_ITEM_WIRE_ID = 16 };
typedef union {
    login_item_data login;
    card_item_data card;
    note_item_data note;
} bluekey_wire_item;

bool bluekey_item_wire_id(cbor_item field, vault_entry_id *id);
void bluekey_item_write_id(cbor_writer *writer, const vault_entry_id *id);
bool bluekey_item_decode_fields(uint8_t kind, cbor_item fields, bluekey_wire_item *out);
void bluekey_item_write_fields(cbor_writer *writer, uint8_t kind, const bluekey_wire_item *row,
    const vault_entry_id *id, uint32_t revision);
