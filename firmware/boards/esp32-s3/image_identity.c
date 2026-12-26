#include "esp_image_identity.h"
#include "hal/platform_runtime.h"

const char *platform_board_name(void) { return "esp32-s3-supermini"; }

STEADKEY_DEFINE_ESP_IMAGE("esp32-s3-supermini-v1");
