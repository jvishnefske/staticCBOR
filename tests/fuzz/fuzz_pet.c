#include <stdlib.h>
#include <string.h>
#include "pet_decode.h"
#include "pet_encode.h"
#include "main_entry.h"

static bool strings_equal(const struct zcbor_string *a, const struct zcbor_string *b)
{
    return (a->len == b->len) && ((a->len == 0) || (memcmp(a->value, b->value, a->len) == 0));
}

static bool pets_equal(const struct Pet *a, const struct Pet *b)
{
    if ((a->names_count != b->names_count)
        || !strings_equal(&a->birthday, &b->birthday)
        || (a->species_choice != b->species_choice)) {
        return false;
    }
    for (size_t i = 0; i < a->names_count; i++) {
        if (!strings_equal(&a->names[i], &b->names[i])) {
            return false;
        }
    }
    return true;
}

/* Decode the input. If it is a valid Pet, it must encode again, and decoding the encoded data
 * must give the same Pet. Any failure in that round trip aborts, so the fuzzer reports it. */
bool fuzz_one_input(const uint8_t *data, size_t size)
{
    /* The encoding can be a few bytes longer than the input, e.g. if the input uses
     * definite-length lists and the encoder uses indefinite-length lists. */
    static uint8_t encoded[8192 + 16];
    size_t decoded_len = 0;
    size_t encoded_len = 0;
    struct Pet decoded;
    struct Pet decoded2;

    if (cbor_decode_Pet(data, size, &decoded, &decoded_len) != ZCBOR_SUCCESS) {
        return false;
    }
    if ((decoded_len + 16) > sizeof(encoded)) {
        /* Too long for the round trip check. */
        return true;
    }
    if ((cbor_encode_Pet(encoded, decoded_len + 16, &decoded, &encoded_len) != ZCBOR_SUCCESS)
        || (cbor_decode_Pet(encoded, encoded_len, &decoded2, NULL) != ZCBOR_SUCCESS)
        || !pets_equal(&decoded, &decoded2)) {
        abort();
    }
    return true;
}
