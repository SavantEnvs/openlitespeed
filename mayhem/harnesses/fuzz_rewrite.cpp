// Fuzz RewriteEngine::parseRules(): the mod_rewrite-compatible rule parser the server
// runs on .htaccess files and vhost "rewrite" blocks (src/http/rewriteengine.cpp,
// rewriterule.cpp: RewriteCond/RewriteRule/RewriteBase/RewriteEngine/RewriteFile lines,
// substitutions, flags, cookie actions, regex compile, <IfModule> blocks).
// The server reads a tenant's .htaccess in HttpContext::loadDeferredRules() ->
// RewriteEngine::loadRewriteFile(), which NUL-terminates the file and calls
// parseRules(buf, list, maps, this /*HttpContext*/, depth + 1, ...); this harness does the
// same on the input, against a fresh HttpContext under a ConfigCtx (as during config load).
// Kept across inputs: nothing; the context, rule list and ConfigCtx are per input.
// "RewriteFile <path>" lines make the parser open and read that file read-only, as the
// server does; nothing is written.
#include <http/httpcontext.h>
#include <http/rewriteengine.h>
#include <http/rewriterulelist.h>
#include <main/configctx.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *buf = (char *)malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = 0;              // loadRewriteFile() NUL-terminates the file it read
    {
        ConfigCtx ctx("fuzz", ".htaccess");
        HttpContext context;
        RewriteRuleList list;
        char *p = buf;
        RewriteEngine::parseRules(p, &list, NULL, &context, 1, 0);
    }
    free(buf);
    return 0;
}
