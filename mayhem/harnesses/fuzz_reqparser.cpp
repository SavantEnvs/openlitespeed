// Fuzz ReqParser (src/http/reqparser.cpp): the query-string and POST-body argument parser
// (application/x-www-form-urlencoded key/value decoding, multipart/form-data boundary and part
// header parsing) that HttpSession::parseReqArgs() runs for modules and the recaptcha check.
//
// The input is a complete HTTP/1 request: header block, then body. The header block goes through
// HttpReq::processHeader() exactly as in fuzz_httpreq (HttpSession::readToHeaderBuf()). Once it
// returns 0 with HEADER_OK, the parser is set up the way HttpSession::parseReqArgs(1, 0, NULL, 0)
// does it (no upload-to-file): ReqParser::init() (query string), and, when Content-Type made
// the body urlencoded or multipart, beginParsePost(). The bytes after the header block are then
// fed through parseUpdate() in chunks of up to 4096, as HttpSession::readReqBody() does, and
// parseDone() finishes, as HttpSession::reqBodyDone() does.
// Kept across inputs: only the read-only HttpServerConfig defaults singleton.
#include <http/httpreq.h>
#include <http/httpserverconfig.h>
#include <http/reqparser.h>
#include <http/smartsettings.h>
#include <log4cxx/logsession.h>
#include <util/autobuf.h>
#include <stdint.h>
#include <stdlib.h>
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
    int ret = 1;
    while (off < size)
    {
        size_t avail = hb.available();
        if (avail > 2048)
            avail = 2048;
        size_t n = size - off < avail ? size - off : avail;
        memcpy(hb.end(), data + off, n);
        hb.used(n);
        off += n;
        ret = req.processHeader();
        if (ret != 1)
            break;
        if (hb.available() <= 50)
        {
            int capacity = hb.capacity();
            if (capacity >= HttpServerConfig::getInstance().getMaxHeaderBufLen())
                return 0;
            if (hb.reserve(capacity + SmartSettings::getHttpBufIncreaseSize()))
                return 0;
        }
    }
    if (ret != 0 || req.getStatus() != HttpReq::HEADER_OK)
        return 0;
    // Bytes read into the header buffer beyond the header block are the start of the body.
    size_t hdrEnd = req.getHttpHeaderEnd();
    size_t inHeaderBuf = hb.size();
    if (hdrEnd > inHeaderBuf)
        return 0;
    size_t bodyOff = off - (inHeaderBuf - hdrEnd);

    ReqParser parser;
    if (parser.init(&req, 0, NULL, 0) != 0)
        return 0;
    if (req.getBodyType() == REQ_BODY_UNKNOWN || parser.beginParsePost() != 0)
        return 0;
    size_t bodyLen = size - bodyOff;
    char *body = (char *)malloc(bodyLen ? bodyLen : 1);
    memcpy(body, data + bodyOff, bodyLen);
    for (size_t pos = 0; pos < bodyLen; )
    {
        size_t n = bodyLen - pos < 4096 ? bodyLen - pos : 4096;
        if (parser.parseUpdate(body + pos, n) != 0)
            break;
        pos += n;
    }
    parser.parseDone();
    free(body);
    return 0;
}
