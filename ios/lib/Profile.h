#ifndef TAPIK_IOS_PROFILE_H
#define TAPIK_IOS_PROFILE_H
#include <stddef.h>
enum { TAP_PRIVATE, TAP_ADDRESS, TAP_DNS, TAP_MTU, TAP_PUBLIC, TAP_ROUTES, TAP_ENDPOINT, TAP_KEEPALIVE, TAP_FIELDS };
/* Validate the whole limited Tapik bridge export. Returns 1 on success. A missing
   optional keepalive is an empty string. Caller buffer: at least 256 bytes. */
int tapik_profile_field(const unsigned char *data, size_t length, int field,
                        char *out, size_t capacity);
#endif
