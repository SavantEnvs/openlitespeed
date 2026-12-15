// Fuzz the HTTP/2 server-side frame layer and HPACK header decoding:
// H2ConnBase::onReadEx2() (src/h2/h2connbase.cpp: client preface check, frame-header parsing,
// SETTINGS / WINDOW_UPDATE / PING / PRIORITY / RST_STREAM / GOAWAY / HEADERS / CONTINUATION /
// PUSH_PROMISE / DATA handling, padding, header-block accumulation, control-frame rate limit),
// then each complete header block through upstream's pinned ls-hpack decoder (lshpack_dec_decode
// with the connection's dynamic table) into UpkdHdrBuilder / UnpackedHeaders
// (src/h2/unpackedheaders.cpp: pseudo-header and field validation, cookie merging).
//
// The input is the raw byte stream a client sends on the connection, preface included (the seeds
// start with "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"). The connection pulls it through getInStream()
// in reads of whatever it asks for, as from a socket, and onReadEx2() is called again while
// bytes remain, as the event loop does while the socket stays readable.
//
// Why H2ConnBase and not H2Connection: H2Connection's vtable reaches
// HioHandlerFactory::getHandler() -> HttpResourceManager -> HttpSession, which links the TLS
// layer (src/sslpp: BoringSSL-only APIs such as SSL_CLIENT_HELLO and SSL_get_cipher_by_value)
// and src/adns (udns). So, like upstream's test/h2/h2connbasetest.cpp, this subclasses
// H2ConnBase and stubs the transport hooks. decodeHeaders() decodes the block exactly as
// H2Connection::decodeReqHdrData() (src/h2/h2connection.cpp:301) does; it does not open streams,
// so DATA frames for a stream go through the frame layer's unknown-stream path.
// Nothing is kept across inputs: connection, HPACK tables and streams are per input.
#include <h2/h2connbase.h>
#include <h2/unpackedheaders.h>
#include <edio/inputstream.h>
#include <edio/outputstream.h>
#include <lshpack.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>

namespace
{
class FuzzInput : public InputStream
{
public:
    FuzzInput(const uint8_t *data, size_t size)
        : m_data(data), m_size(size), m_off(0) {}
    size_t remaining() const    {   return m_size - m_off;  }
    int read(char *buf, int len)
    {
        size_t n = m_size - m_off;
        if (n == 0 || len <= 0)
            return 0;               // nothing more for now: "would block"
        if (n > (size_t)len)
            n = len;
        memcpy(buf, m_data + m_off, n);
        m_off += n;
        return (int)n;
    }
    int readv(struct iovec *vec, int count)
    {
        int total = 0;
        for (int i = 0; i < count; ++i)
        {
            int n = read((char *)vec[i].iov_base, vec[i].iov_len);
            total += n;
            if (n < (int)vec[i].iov_len)
                break;
        }
        return total;
    }
private:
    const uint8_t *m_data;
    size_t m_size;
    size_t m_off;
};


class DiscardOutput : public OutputStream
{
public:
    int write(const char *, int size)   {   return size;    }
    int writev(const struct iovec *vec, int count)
    {
        int total = 0;
        for (int i = 0; i < count; ++i)
            total += vec[i].iov_len;
        return total;
    }
    int flush()                         {   return 0;   }
    int close()                         {   return 0;   }
};


class FuzzH2Conn : public H2ConnBase
{
public:
    explicit FuzzH2Conn(FuzzInput *in) : m_in(in)  {   setOS(&m_out);  }

    LogSession *getLogSession() const              {   return NULL;    }
    void suspendRead()                             {}
    InputStream *getInStream()                     {   return m_in;    }
    int flush()                                    {   return 0;       }
    int onCloseEx()                                {   return 0;       }
    void recycle()                                 {}
    void continueWrite()                           {}
    bool isPauseWrite() const                      {   return false;   }
    int assignStreamHandler(H2StreamBase *)         {   return 0;       }
    int onWriteEx2()                               {   return 0;       }
    int doGoAway(H2ErrorCode)                      {   return 0;       }
    int appendSendfileOutput(int, off_t, int)       {   return 0;       }
    void recycleStream(H2StreamBase *)              {}

    // Same decode loop as H2Connection::decodeReqHdrData().
    int decodeHeaders(uint32_t, unsigned char *pSrc, int length, unsigned char)
    {
        UpkdHdrBuilder builder(new UnpackedHeaders(), false, NULL, 0, false);
        const unsigned char *src = pSrc;
        const unsigned char *bufEnd = pSrc + length;
        int headerError = LSXPACK_OK;
        lsxpack_header_t *hdr = NULL;
        size_t mini_space = 0;
        while (src < bufEnd)
        {
            hdr = builder.prepareDecode(hdr, mini_space);
            if (!hdr)
                return LS_FAIL;
            int rc = lshpack_dec_decode(&m_hpack_dec, &src, bufEnd, hdr);
            if (rc < 0)
            {
                if (rc == LSHPACK_ERR_MORE_BUF)
                {
                    mini_space = hdr->val_len;
                    continue;
                }
                return LS_FAIL;     // H2Connection sends GOAWAY(COMPRESSION_ERROR)
            }
            if (headerError == LSXPACK_OK)
            {
                lsxpack_err_code lrc = builder.process(hdr);
                if (lrc != LSXPACK_OK)
                {
                    headerError = lrc;
                    builder.discardDecodedHeader(hdr);
                }
            }
            else
                builder.discardDecodedHeader(hdr);
            hdr = NULL;
        }
        if (headerError == LSXPACK_OK)
            builder.end();
        return 0;
    }

private:
    FuzzInput *m_in;
    DiscardOutput m_out;
};
}


extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzInput in(data, size);
    FuzzH2Conn conn(&in);
    while (in.remaining() > 0)
    {
        size_t before = in.remaining();
        if (conn.onReadEx2() < 0 || in.remaining() == before)
            break;
    }
    return 0;
}
