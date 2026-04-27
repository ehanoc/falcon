#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../falcon.h"
#include "../deterministic.h"

// A few message lengths to test round-trips.
static const size_t test_lengths[] = { 0, 1, 32, 127, 255, 511 };
#define NUM_TESTS (sizeof(test_lengths) / sizeof(test_lengths[0]))

static void fill_data(uint8_t *data, size_t len) {
	for (size_t i = 0; i < len; i++) {
		data[i] = (uint8_t)(i * 7 + 13);
	}
}

static void abort_on_error(const char *op, int r, size_t data_len) {
	if (r != 0) {
		fprintf(stderr, "FAIL: %s (data_len=%zu) returned %d\n", op, data_len, r);
		exit(EXIT_FAILURE);
	}
}

int main(void) {
	uint8_t pubkey[FALCON_DET512_PUBKEY_SIZE];
	uint8_t privkey[FALCON_DET512_PRIVKEY_SIZE];
	uint8_t sig_comp[FALCON_DET512_SIG_COMPRESSED_MAXSIZE];
	uint8_t sig_ct[FALCON_DET512_SIG_CT_SIZE];
	size_t sig_len;

	// Fixed key seed.
	shake256_context key_rng;
	shake256_init_prng_from_seed(&key_rng, "det512-key-seed", 15);

	int r = falcon_det512_keygen(&key_rng, privkey, pubkey);
	abort_on_error("falcon_det512_keygen", r, 0);

	printf("det512 keygen ok.\n");

	for (size_t t = 0; t < NUM_TESTS; t++) {
		size_t data_len = test_lengths[t];
		uint8_t data[511];
		fill_data(data, data_len);

		// Sign compressed.
		sig_len = sizeof(sig_comp);
		r = falcon_det512_sign_compressed(sig_comp, &sig_len, privkey, data, data_len);
		abort_on_error("falcon_det512_sign_compressed", r, data_len);

		int v = falcon_det512_get_salt_version(sig_comp);
		if (v != FALCON_DET1024_CURRENT_SALT_VERSION) {
			fprintf(stderr, "FAIL: unexpected salt version %d (data_len=%zu)\n", v, data_len);
			exit(EXIT_FAILURE);
		}

		// Verify compressed.
		r = falcon_det512_verify_compressed(sig_comp, sig_len, pubkey, data, data_len);
		abort_on_error("falcon_det512_verify_compressed", r, data_len);

		// Convert to CT.
		r = falcon_det512_convert_compressed_to_ct(sig_ct, sig_comp, sig_len);
		abort_on_error("falcon_det512_convert_compressed_to_ct", r, data_len);

		int vct = falcon_det512_get_salt_version(sig_ct);
		if (vct != FALCON_DET1024_CURRENT_SALT_VERSION) {
			fprintf(stderr, "FAIL: unexpected CT salt version %d (data_len=%zu)\n", vct, data_len);
			exit(EXIT_FAILURE);
		}

		// Verify CT.
		r = falcon_det512_verify_ct(sig_ct, pubkey, data, data_len);
		abort_on_error("falcon_det512_verify_ct", r, data_len);

		printf("det512 round-trip ok for data_len=%zu (sig_len=%zu)\n", data_len, sig_len);
	}

	printf("\nAll det512 sanity tests passed.\n");
	return 0;
}
