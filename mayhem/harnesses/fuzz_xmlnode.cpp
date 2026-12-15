// Fuzz XmlTreeBuilder::parse(): the XML server/vhost configuration loader
// (src/util/xmlnode.cpp, on expat) and the XmlNode tree it builds.
// The input is written to a scratch file under $TMPDIR, since parse() takes a path.
#include <util/xmlnode.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char s_path[4096];

static void walk(const XmlNode *n, int depth)
{
    if (!n || depth > 64)
        return;
    volatile const char *v = n->getValue();
    (void)v;
    n->getChildValue("name");
    XmlNodeList l;
    n->getAllChildren(l);
    for (XmlNodeList::const_iterator it = l.begin(); it != l.end(); ++it)
        walk(*it, depth + 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!s_path[0])
    {
        const char *t = getenv("TMPDIR");
        snprintf(s_path, sizeof(s_path), "%s/ols_xml_XXXXXX", (t && *t) ? t : "/tmp");
        int fd = mkstemp(s_path);
        if (fd < 0)
            return 0;
        close(fd);
    }
    FILE *f = fopen(s_path, "wb");
    if (!f)
        return 0;
    fwrite(data, 1, size, f);
    fclose(f);
    char err[1024];
    XmlTreeBuilder tb;
    XmlNode *root = tb.parse(s_path, err, sizeof(err));
    if (root)
    {
        walk(root, 0);
        delete root;
    }
    return 0;
}
