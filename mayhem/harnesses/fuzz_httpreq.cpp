// Fuzz HttpReq::processHeader(): the HTTP/1 request-line and request-header parser
// (src/http/httpreq.cpp: processRequestLine/parseMethod/parseURI/host, processHeaderLines,
// Cookie folding, Transfer-Encoding/Content-Length/Range/Accept-Encoding handling).
// It drives a fresh HttpReq exactly as HttpSession::readToHeaderBuf() does with client
// bytes: append at most min(available, 2048) bytes to the request's header buffer, call
// processHeader(), stop on any result other than 1 ("need more data"), and grow the buffer
// when 50 bytes or less are free, up to HttpServerConfig's max header buffer length.
// Kept across inputs: only the read-only HttpServerConfig defaults singleton.
#include <http/httpreq.h>
#include <http/httpserverconfig.h>
#include <http/smartsettings.h>
#include <log4cxx/logsession.h>
#include <util/autobuf.h>
#include <stdint.h>
#include <string.h>

namespace
{
class FuzzLogSession : public LogSession
{
public:
    FuzzLogSession() {}
    virtual ~FuzzLogSession() {}
    virtual const char *buildLogId() { return "fuzz"; }
};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzLogSession log;
    HttpReq req;
    req.setILog(&log);
    AutoBuf &hb = req.getHeaderBuf();
    size_t off = 0;
    while (off < size)
    {
        size_t avail = hb.available();
        if (avail > 2048)
            avail = 2048;
        size_t n = size - off < avail ? size - off : avail;
        memcpy(hb.end(), data + off, n);
        hb.used(n);
        off += n;
        if (req.processHeader() != 1)
            break;
        if (hb.available() <= 50)
        {
            int capacity = hb.capacity();
            if (capacity >= HttpServerConfig::getInstance().getMaxHeaderBufLen())
                break;      // the server answers 414 here
            if (hb.reserve(capacity + SmartSettings::getHttpBufIncreaseSize()))
                break;
        }
    }
    return 0;
}
