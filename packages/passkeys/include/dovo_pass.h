#ifndef DOVO_PASS_H
#define DOVO_PASS_H
#include <stdint.h>
#include <stddef.h>
typedef struct { uint8_t *data; size_t len; } DovoBuffer;
DovoBuffer dovo_pass_execute(const uint8_t *data, size_t len);
void dovo_pass_free(DovoBuffer buffer);
#endif
