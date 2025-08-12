// Copyright (c) 2022. Geoff Twardokus
// Reuse permitted under the MIT License as specified in the LICENSE file within this project.

#ifndef CPP_V2VCRYPTO_H
#define CPP_V2VCRYPTO_H

#include <openssl/ec.h>
#include <cstdint>
#include <cstddef>

void sha256sum(void* data, unsigned long length, unsigned char* md);
void ecdsa_sign(unsigned char *hash, EC_KEY *signing_key, unsigned int* signature_buffer_length, unsigned char *signature);
int ecdsa_verify(unsigned char *hash, unsigned char *signature, const unsigned int* signature_buffer_length, EC_KEY *verification_key);
void haetae_sign(uint8_t *signature, size_t &signature_len, uint8_t *message, size_t message_len, uint8_t *private_key);
bool haetae_verify(uint8_t *message, size_t message_len, uint8_t *signature, size_t signature_len, uint8_t *public_key);

#endif //CPP_V2VCRYPTO_H
