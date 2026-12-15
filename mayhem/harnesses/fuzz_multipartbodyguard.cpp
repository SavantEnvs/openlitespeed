// Fuzz MultipartBodyGuard: the streaming multipart/form-data scanner that inspects
// request bodies for NUL payloads (src/http/multipartbodyguard.cpp).
// Input: first line = Content-Type header value; byte after it = split seed;
// the rest = the request body, fed to inspect() in pieces as it arrives.
#include <http/multipartbodyguard.h>
#include <stdint.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *nl = (const uint8_t *)memchr(data, '\n', size);
    if (!nl || nl + 1 >= data + size)
        return -1;
    int ctLen = (int)(nl - data);
    uint8_t seed = nl[1];
    const char *body = (const char *)nl + 2;
    size_t len = size - (ctLen + 2);
    MultipartBodyGuard g;
    g.init((const char *)data, ctLen, (seed & 0x80) ? 4096 : 0);
    size_t piece = (seed & 0x7f) + 1;
    while (len > 0)
    {
        size_t k = len < piece ? len : piece;
        if (!g.inspect(body, k))
            break;
        body += k; len -= k;
    }
    return 0;
}
