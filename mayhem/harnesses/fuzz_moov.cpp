// Fuzz the MP4/MOV moov-atom parser used for "?start=" pseudo-streaming of served
// video files (src/http/moov.cpp): get_mini_moov(), then get_moov() until done,
// then get_mdat(), exactly as the server's static-file handler drives them.
// Input: 1 byte start time (seconds), then the video file bytes.
#include <http/moov.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    float start = (float)data[0] / 4.0f;
    FILE *f = tmpfile();   // honors TMPDIR via glibc
    if (!f)
        return 0;
    if (size > 1)
        fwrite(data + 1, 1, size - 1, f);
    fflush(f);
    int fd = fileno(f);
    unsigned char *mini = NULL;
    uint32_t miniSize = 0;
    if (get_mini_moov(fd, &mini, &miniSize) == 1)
    {
        moov_data_t md;
        memset(&md, 0, sizeof(md));
        md.remaining_bytes = 1;
        int r, steps = 0;
        do
        {
            r = get_moov(fd, start, 0, &md, mini, miniSize);
            if (r >= 0 && md.is_mem)
            {
                free(md.mem.buffer);
                md.mem.buffer = NULL;
            }
        }
        while (r == 0 && ++steps < 64);
        uint64_t ms = 0, msz = 0;
        int m64 = 0;
        get_mdat(fd, start, 0, &ms, &msz, &m64, mini, miniSize);
    }
    free(mini);
    fclose(f);
    return 0;
}
