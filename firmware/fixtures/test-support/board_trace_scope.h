#pragma once
#include <stdbool.h>
#include <stddef.h>

bool board_trace_enter(const char *entry, size_t input_length);
void board_trace_leave(bool owner, size_t output_length);
