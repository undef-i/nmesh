#ifndef AGVAES_H
#define AGVAES_H

#include <stddef.h>
#include <stdint.h>

typedef void (*AgVaesEnc4Fn) (uint8_t *ct[4], uint8_t *ct2[4],
                              uint8_t *mac[4], const uint8_t *pt[4],
                              const size_t pt_len[4], uint8_t *pt2[4],
                              const size_t pt2_len[4], const uint8_t *ad[4],
                              const size_t ad_len[4],
                              const uint8_t *nonce[4],
                              const uint8_t key[32]);
typedef void (*AgVaesDec4Fn) (uint8_t *pt[4], const uint8_t *ct[4],
                              const size_t ct_len[4], const uint8_t *mac[4],
                              const uint8_t *ad[4], const size_t ad_len[4],
                              const uint8_t *nonce[4],
                              const uint8_t key[32], int rc[4]);

int ag_vaes_init (AgVaesEnc4Fn *enc4, AgVaesDec4Fn *dec4);

#endif
