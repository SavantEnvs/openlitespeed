// Fuzz HttpMethod::parse()/parse2(): the HTTP/1 request-line method recognizer
// (src/http/httpmethod.cpp) that HttpReq::processRequestLine() calls on the first
// bytes of every request. The input is the start of a request line. HttpReq hands
// the parser a pointer into its header buffer, which is an AutoBuf allocated with at
// least HEADER_BUF_INIT_SIZE (2048) bytes (httpreq.cpp: m_headerBuf(HEADER_BUF_INIT_SIZE)),
// so the harness lays the input out the same way: copied into a zeroed 2048-byte
// (or larger) buffer, NUL-terminated.
#include <http/httpmethod.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t cap = size + 1 < 2048 ? 2048 : size + 1;
    char *buf = (char *)calloc(1, cap);
    memcpy(buf, data, size);
    http_method_t m2 = HttpMethod::parse2(buf);
    http_method_t m = HttpMethod::parse(buf);
    if (m2 > 0 && m2 < HttpMethod::HTTP_METHOD_END)
    {
        volatile const char *name = HttpMethod::get(m2);
        volatile int len = HttpMethod::getLen(m2);
        (void)name; (void)len;
    }
    (void)m;
    free(buf);
    return 0;
}
