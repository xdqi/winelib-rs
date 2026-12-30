/* Private to the two halves of a single executable. Never put function
 * addresses in the PE file. A copied bootstrap must fail in another process. */
#include <stdint.h>
struct ticket {
    uint32_t version;
    uint32_t page;
    uint8_t nonce[16];
};
struct binding {
    struct ticket ticket;
    uint64_t table;
};
_Static_assert(sizeof(struct ticket) == 24 && sizeof(struct binding) == 32, "bootstrap ABI");
extern const struct ticket winelib_ticket;
