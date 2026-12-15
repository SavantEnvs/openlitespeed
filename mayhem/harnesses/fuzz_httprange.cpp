// Fuzz HttpRange::parse(): the HTTP "Range:" request-header parser, then every
// accessor the server uses to build the 206 response (src/http/httprange.cpp).
// Input: 8 bytes little-endian entity length, then the Range header value.
#include <http/httprange.h>
#include <lsr/ls_xpool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return -1;
    int64_t el;
    memcpy(&el, data, 8);
    // The server's only caller is staticfilehandler.cpp's processRange(), which builds
    // HttpRange(pCache->getFileSize()) and is reached only when getFileSize() > 0
    // (staticfilehandler.cpp:519). Other entity lengths are not a server input: reject them.
    if (el <= 0)
        return -1;
    data += 8; size -= 8;
    char *buf = (char *)malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = 0;              // parse() takes a NUL-terminated header value
    ls_xpool_t *pool = ls_xpool_new();
    HttpRange *r = new (ls_xpool_alloc(pool, sizeof(HttpRange))) HttpRange((off_t)el);
    if (r->parse(buf, pool) == 0)
    {
        char out[256];
        off_t b, e;
        int n = r->count();
        for (int i = 0; i < n; ++i)
        {
            r->getContentOffset(i, b, e);
            r->getContentRangeString(i, out, sizeof(out));
        }
        if (n == 1)
            r->getContentOffset(b, e);
    }
    r->~HttpRange();
    ls_xpool_delete(pool);
    free(buf);
    return 0;
}
