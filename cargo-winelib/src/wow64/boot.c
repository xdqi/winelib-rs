#include "boot.h"

/* A separate translation unit keeps the template initializer out of the
 * consumer. The host fills only this read-only data section before sealing. */
__attribute__((section(".wlboot"), aligned(8)))
const struct ticket winelib_ticket = { 1, 0, {0} };
