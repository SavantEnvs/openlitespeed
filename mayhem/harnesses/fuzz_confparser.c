// Fuzz the lsr config-line tokenizer (src/lsr/ls_confparser.c): quoting, escapes
// and key/value splitting used when reading server/vhost config values.
// Input: 1 selector byte (line / key-value / multi-line), then the text.
#include <lsr/ls_confparser.h>
#include <lsr/ls_objarray.h>
#include <lsr/ls_str.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    int mode = data[0] % 3;
    // Callers (plainconf, the config loaders) hand it NUL-terminated C strings and the
    // tokenizer uses strpbrk() on them, so the text is NUL-terminated here too.
    char *buf = (char *)malloc(size);
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = 0;
    const char *b = buf, *e = buf + size - 1;
    ls_confparser_t cp;
    ls_confparser(&cp);
    ls_objarray_t *arr = NULL;
    if (mode == 0)
        arr = ls_confparser_line(&cp, b, e);
    else if (mode == 1)
        arr = ls_confparser_linekv(&cp, b, e);
    else
        arr = ls_confparser_multi(&cp, b, e);
    if (arr)
    {
        volatile size_t total = 0;
        int n = ls_objarray_getsize(arr);
        for (int i = 0; i < n; ++i)
        {
            ls_str_t *s = (ls_str_t *)ls_objarray_getobj(arr, i);
            if (s)
            {
                const char *p = ls_str_cstr(s);
                size_t l = ls_str_len(s);
                for (size_t j = 0; j < l; ++j)
                    total += (unsigned char)p[j];
            }
        }
    }
    ls_confparser_d(&cp);
    free(buf);
    return 0;
}
