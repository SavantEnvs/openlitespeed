// Fuzz SsiScript::parse(): the server-side-include page parser (src/ssi/ssiscript.cpp:
// <!--#directive attr="..." --> tags, include/echo/set/config/exec attributes, if/elif
// expressions via Expression and SubstFormat), run on .shtml pages the server serves.
// HttpSession (httpsession.cpp, "pScript->parse(pTagConfig, parseFd, pCache->getKey())")
// opens the served file and passes its fd; pTagConfig is NULL when the request has no vhost,
// as here. The input is written to one scratch file under $TMPDIR, rewritten per input.
// Kept across inputs: the scratch file path only.
#include <ssi/ssiscript.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char s_path[4200];

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *t = getenv("TMPDIR");
    char dir[4096];
    snprintf(dir, sizeof(dir), "%s/ols_ssi_XXXXXX", (t && *t) ? t : "/tmp");
    if (!mkdtemp(dir))
        abort();
    snprintf(s_path, sizeof(s_path), "%s/page.shtml", dir);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *f = fopen(s_path, "wb");
    if (!f)
        return 0;
    fwrite(data, 1, size, f);
    fclose(f);
    int fd = open(s_path, O_RDONLY);
    if (fd == -1)
        return 0;
    {
        SsiScript script;
        script.parse(NULL, fd, s_path);
    }
    close(fd);
    return 0;
}
