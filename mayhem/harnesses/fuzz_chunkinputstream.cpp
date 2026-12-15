// Fuzz ChunkInputStream: the HTTP/1.1 "Transfer-Encoding: chunked" request-body
// decoder (src/http/chunkinputstream.cpp) — chunk-size lines, extensions, CRLF
// framing and trailers. The body bytes are served by an in-memory InputStream in
// read sizes the input chooses, as a socket would deliver them.
#include <http/chunkinputstream.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>

class MemIS : public InputStream
{
public:
    const uint8_t *p; size_t n; size_t step;
    int read(char *pBuf, int size) override
    {
        if (n == 0)
            return 0;
        size_t k = (size_t)size;
        if (k > step) k = step;
        if (k > n) k = n;
        memcpy(pBuf, p, k);
        p += k; n -= k;
        return (int)k;
    }
    int readv(struct iovec *v, int count) override
    {
        int total = 0;
        for (int i = 0; i < count; ++i)
        {
            int r = read((char *)v[i].iov_base, (int)v[i].iov_len);
            if (r <= 0) return total ? total : r;
            total += r;
            if ((size_t)r < v[i].iov_len) break;
        }
        return total;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return -1;
    MemIS mem;
    mem.step = (data[0] % 64) + 1;      // socket read granularity
    int outSize = (data[1] % 128) + 1;  // caller's read buffer size
    mem.p = data + 2; mem.n = size - 2;
    ChunkInputStream cis;
    cis.setStream(&mem);
    cis.open();
    char buf[4096];
    for (int iter = 0; iter < 100000; ++iter)
    {
        // read() is the server's only entry (ChunkInputStream::readv() is an
        // unimplemented assert stub upstream).
        int r = cis.read(buf, outSize);
        if (r <= 0 || cis.eos() || cis.fail())
            break;
    }
    return 0;
}
