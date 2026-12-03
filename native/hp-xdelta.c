/* Local XDelta3 decode bridge. Upstream license and source references are
 * distributed alongside the compiled module. No files or network APIs. */
#include <stdint.h>
#include "xdelta3.h"
#define HP_MAX (128u * 1024u * 1024u)
int hp_decode(const uint8_t *src, unsigned src_len,
              const uint8_t *patch, unsigned patch_len,
              uint8_t *out, unsigned out_cap) {
    usize_t written = 0;
    if (!src_len || !patch_len || !out_cap || src_len > HP_MAX ||
        patch_len > HP_MAX || out_cap > HP_MAX) return -1;
    int rc = xd3_decode_memory(patch, patch_len, src, src_len,
                               out, &written, out_cap, 0);
    if (rc || !written || written > out_cap) return -1;
    return (int)written;
}
