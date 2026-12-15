// Fuzz plainconf::parseFile(): the plain-text server / virtual-host configuration
// parser (src/main/plainconf.cpp) — blocks, multi-line values, includes, the keyword
// table — that builds the XmlNode tree the server is configured from.
// parseFile() takes a path, so the input is written to a scratch file under $TMPDIR.
#include <main/plainconf.h>
#include <util/xmlnode.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char s_dir[4096];
static char s_path[4200];

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *t = getenv("TMPDIR");
    snprintf(s_dir, sizeof(s_dir), "%s/ols_conf_XXXXXX", (t && *t) ? t : "/tmp");
    if (!mkdtemp(s_dir))
        abort();
    snprintf(s_path, sizeof(s_path), "%s/httpd_config.conf", s_dir);
    plainconf::init();          // read-only keyword table, built once
    plainconf::setRootPath(s_dir);
    // The first flush switches plainconf from buffering errors in memory to logging them
    // directly; do it once here so every input sees the same mode.
    plainconf::flushErrorLog();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *f = fopen(s_path, "wb");
    if (!f)
        return 0;
    fwrite(data, 1, size, f);
    fclose(f);
    XmlNode *root = plainconf::parseFile(s_path, "httpServerConfig");
    if (root)
        plainconf::release(root);
    plainconf::release();
    plainconf::flushErrorLog();  // drain anything buffered so inputs don't accumulate state
    return 0;
}
