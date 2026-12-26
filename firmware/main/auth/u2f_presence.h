#pragma once
#include <stdbool.h>
#include <stdint.h>

int64_t steadkey_u2f_presence_started(int64_t now);
bool steadkey_u2f_presence_waiting(int64_t now);
bool steadkey_u2f_presence_note_touch(int64_t now, int64_t press_started);
void steadkey_u2f_presence_cancel_channel(uint32_t cid);
void steadkey_u2f_presence_reset(void);
bool steadkey_u2f_presence_waiting_for(uint32_t cid, const uint8_t digest[32], int64_t now);
bool steadkey_u2f_presence_take_or_wait(uint32_t cid, const uint8_t digest[32], int64_t now);
