#include "s3_application_gate.h"

#include <stdatomic.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static StaticSemaphore_t application_storage;
static SemaphoreHandle_t application;
static atomic_bool touch_waiting;
static atomic_bool touch_cancelled;

bool steadkey_s3_application_init(void)
{
    atomic_store(&touch_waiting, false);
    atomic_store(&touch_cancelled, false);
    application = xSemaphoreCreateMutexStatic(&application_storage);
    return application != NULL;
}

bool steadkey_s3_application_try_enter(void)
{
    return application && xSemaphoreTake(application, 0) == pdTRUE;
}

void steadkey_s3_application_leave(void)
{
    xSemaphoreGive(application);
}

void steadkey_s3_application_set_touch_waiting(bool waiting)
{
    atomic_store(&touch_waiting, waiting);
}

bool steadkey_s3_application_touch_waiting(void)
{
    return atomic_load(&touch_waiting);
}

void steadkey_s3_application_cancel_touch(void)
{
    atomic_store(&touch_cancelled, true);
}

void steadkey_s3_application_clear_cancel(void)
{
    atomic_store(&touch_cancelled, false);
}

bool steadkey_s3_application_touch_cancelled(void)
{
    return atomic_load(&touch_cancelled);
}
