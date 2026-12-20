#include "s3_application_gate.h"

#include <stdatomic.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static StaticSemaphore_t application_storage;
static SemaphoreHandle_t application;
static atomic_bool touch_waiting;
static atomic_bool touch_cancelled;

bool bluekey_s3_application_init(void)
{
    atomic_store(&touch_waiting, false);
    atomic_store(&touch_cancelled, false);
    application = xSemaphoreCreateMutexStatic(&application_storage);
    return application != NULL;
}

bool bluekey_s3_application_try_enter(void)
{
    return application && xSemaphoreTake(application, 0) == pdTRUE;
}

void bluekey_s3_application_leave(void)
{
    xSemaphoreGive(application);
}

void bluekey_s3_application_set_touch_waiting(bool waiting)
{
    atomic_store(&touch_waiting, waiting);
}

bool bluekey_s3_application_touch_waiting(void)
{
    return atomic_load(&touch_waiting);
}

void bluekey_s3_application_cancel_touch(void)
{
    atomic_store(&touch_cancelled, true);
}

void bluekey_s3_application_clear_cancel(void)
{
    atomic_store(&touch_cancelled, false);
}

bool bluekey_s3_application_touch_cancelled(void)
{
    return atomic_load(&touch_cancelled);
}
