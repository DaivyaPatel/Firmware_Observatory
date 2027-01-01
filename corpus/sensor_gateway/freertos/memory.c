#include <string.h>

void *memcpy(void *dest, const void *src, size_t size)
{
    unsigned char *out = dest;
    const unsigned char *in = src;
    while (size--) {
        *out++ = *in++;
    }
    return dest;
}

void *memset(void *dest, int value, size_t size)
{
    unsigned char *out = dest;
    while (size--) {
        *out++ = (unsigned char)value;
    }
    return dest;
}
