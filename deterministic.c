#include <stdint.h>
#include <string.h>

#include "falcon.h"
#include "inner.h"
#include "deterministic.h"

/* ==================================================================== */
/* Generic helpers parameterized by logn */

static uint8_t falcon_det_salt_rest[38] = {"FALCON_DET"};

static void falcon_det_write_salt(uint8_t dst[40], uint8_t salt_version, unsigned logn) {
	dst[0] = salt_version;
	dst[1] = (uint8_t)logn;
	memcpy(dst + 2, falcon_det_salt_rest, 38);
}

static void falcon_det_resalt_with_len(uint8_t *salted_sig,
	const uint8_t *unsalted_sig, size_t unsalted_sig_len) {
	unsigned logn = unsalted_sig[0] & 0x0F;
	salted_sig[0] = unsalted_sig[0] & ~0x80;
	falcon_det_write_salt(salted_sig + 1, unsalted_sig[1], logn);
	memcpy(salted_sig + 41, unsalted_sig + 2, unsalted_sig_len - 2);
}

static int falcon_det_keygen(shake256_context *rng, void *privkey, void *pubkey,
	unsigned logn) {
	uint8_t tmpkg[FALCON_TMPSIZE_KEYGEN(logn)];

	return falcon_keygen_make(rng, logn,
		privkey, FALCON_PRIVKEY_SIZE(logn),
		pubkey, FALCON_PUBKEY_SIZE(logn),
		tmpkg, FALCON_TMPSIZE_KEYGEN(logn));
}

static int falcon_det_sign_compressed(void *sig, size_t *sig_len,
	const void *privkey, const void *data, size_t data_len,
	unsigned logn) {

	shake256_context detrng;
	shake256_context hd;
	uint8_t tmpsd[FALCON_TMPSIZE_SIGNDYN(logn)];
	uint8_t logn_buf[1] = { (uint8_t)logn };
	uint8_t salt[40];

	size_t saltedsig_len = FALCON_SIG_COMPRESSED_MAXSIZE(logn);
	uint8_t saltedsig[FALCON_SIG_COMPRESSED_MAXSIZE(logn)];

	if (falcon_get_logn(privkey, FALCON_PRIVKEY_SIZE(logn)) != (int)logn) {
		return FALCON_ERR_FORMAT;
	}

	// SHAKE(logn || privkey || data), set to output mode.
	shake256_init(&detrng);
	shake256_inject(&detrng, logn_buf, 1);
	shake256_inject(&detrng, privkey, FALCON_PRIVKEY_SIZE(logn));
	shake256_inject(&detrng, data, data_len);
	shake256_flip(&detrng);

	falcon_det_write_salt(salt, FALCON_DET1024_CURRENT_SALT_VERSION, logn);

	// SHAKE(salt || data), still in input mode.
	shake256_init(&hd);
	shake256_inject(&hd, salt, 40);
	shake256_inject(&hd, data, data_len);

	int r = falcon_sign_dyn_finish(&detrng, saltedsig, &saltedsig_len,
		FALCON_SIG_COMPRESSED, privkey, FALCON_PRIVKEY_SIZE(logn),
		&hd, salt, tmpsd, FALCON_TMPSIZE_SIGNDYN(logn));
	if (r != 0) {
		return r;
	}

	// Transform the salted signature to unsalted format.
	uint8_t *sigbytes = sig;
	sigbytes[0] = saltedsig[0] | 0x80;
	sigbytes[1] = FALCON_DET1024_CURRENT_SALT_VERSION;
	memcpy(sigbytes + 2, saltedsig + 41, saltedsig_len - 41);

	*sig_len = saltedsig_len - 40 + 1;

	return 0;
}

static int falcon_det_convert_compressed_to_ct(void *sig_ct,
	const void *sig_compressed, size_t sig_compressed_len,
	unsigned logn, uint8_t sig_compressed_header, uint8_t sig_ct_header,
	size_t sig_ct_size) {

	// max 1024 coefficients (logn=10)
	int16_t coeffs[1 << 10];
	size_t v;

	if (((uint8_t*)sig_compressed)[0] != sig_compressed_header) {
		return FALCON_ERR_BADSIG;
	}

	// Decode signature's s_bytes into signed-integer coefficients.
	v = Zf(comp_decode)(coeffs, logn, ((uint8_t*)sig_compressed) + 2,
		sig_compressed_len - 2);
	if (v == 0) {
		return FALCON_ERR_SIZE;
	}

	uint8_t *sig = sig_ct;
	sig[0] = sig_ct_header;
	sig[1] = ((uint8_t*)sig_compressed)[1]; // Copy the salt_version byte.

	// Encode the signed-integer coefficients into CT format.
	v = Zf(trim_i16_encode)(sig + 2, sig_ct_size - 2, coeffs, logn,
		Zf(max_sig_bits)[logn]);
	if (v == 0) {
		return FALCON_ERR_SIZE;
	}

	return 0;
}

static int falcon_det_verify_compressed(const void *sig, size_t sig_len,
	const void *pubkey, const void *data, size_t data_len,
	unsigned logn, uint8_t sig_compressed_header, size_t pubkey_size) {

	uint8_t tmpvv[FALCON_TMPSIZE_VERIFY(logn)];
	uint8_t salted_sig[FALCON_SIG_COMPRESSED_MAXSIZE(logn)];

	if (sig_len < 2) {
		return FALCON_ERR_BADSIG;
	}

	if (((uint8_t*)sig)[0] != sig_compressed_header) {
		return FALCON_ERR_BADSIG;
	}

	// Add back the salt; drop the version byte.
	size_t salted_sig_len = sig_len + 40 - 1;

	if (salted_sig_len > FALCON_SIG_COMPRESSED_MAXSIZE(logn)){
		return FALCON_ERR_BADSIG;
	}

	falcon_det_resalt_with_len(salted_sig, sig, sig_len);

	return falcon_verify(salted_sig, salted_sig_len, FALCON_SIG_COMPRESSED,
		pubkey, pubkey_size, data, data_len,
		tmpvv, FALCON_TMPSIZE_VERIFY(logn));
}

static int falcon_det_verify_ct(const void *sig,
	const void *pubkey, const void *data, size_t data_len,
	unsigned logn, uint8_t sig_ct_header, size_t sig_ct_size, size_t pubkey_size) {

	uint8_t tmpvv[FALCON_TMPSIZE_VERIFY(logn)];
	uint8_t salted_sig[FALCON_SIG_CT_SIZE(logn)];

	if (((uint8_t*)sig)[0] != sig_ct_header) {
		return FALCON_ERR_BADSIG;
	}

	falcon_det_resalt_with_len(salted_sig, sig, sig_ct_size);

	return falcon_verify(salted_sig, FALCON_SIG_CT_SIZE(logn), FALCON_SIG_CT,
		pubkey, pubkey_size, data, data_len,
		tmpvv, FALCON_TMPSIZE_VERIFY(logn));
}

static int falcon_det_get_salt_version(const void* sig) {
	return ((uint8_t*)sig)[1];
}

static int falcon_det_pubkey_coeffs(uint16_t *h, const void *pubkey,
	unsigned logn, size_t pubkey_size) {
	if (Zf(modq_decode)(h, logn, (uint8_t*)pubkey + 1, pubkey_size - 1)
		!= pubkey_size - 1)
	{
		return FALCON_ERR_FORMAT;
	}
	return 0;
}

static void falcon_det_hash_to_point_coeffs(uint16_t *c, const void *data,
	size_t data_len, uint8_t salt_version, unsigned logn) {
	uint8_t salt[40];
	falcon_det_write_salt(salt, salt_version, logn);

	shake256_context ctx;
	shake256_init(&ctx);
	shake256_inject(&ctx, salt, 40);
	shake256_inject(&ctx, data, data_len);
	shake256_flip(&ctx);

	uint8_t tmp[(1 << 10) * 2];
	Zf(hash_to_point_ct)((inner_shake256_context *)&ctx, c, logn, tmp);
}

#define Q     12289

static int falcon_det_s2_coeffs(int16_t *s2, const void* sig,
	unsigned logn, uint8_t sig_ct_header, size_t sig_ct_size) {

	if (((uint8_t*)sig)[0] != sig_ct_header) {
		return FALCON_ERR_FORMAT;
	}

	size_t v = Zf(trim_i16_decode)(s2, logn, Zf(max_sig_bits)[logn],
		(uint8_t*)sig + 2, sig_ct_size - 2);
	if (v != sig_ct_size - 2) {
		return FALCON_ERR_FORMAT;
	}
	return 0;
}

static int falcon_det_s1_coeffs(int16_t *s1, const uint16_t *h,
	const uint16_t *c, const int16_t *s2, unsigned logn) {
	size_t u, n;
	n = (size_t)1 << logn;

	uint16_t h_ntt[1 << 10];
	for (u = 0; u < n; u++) {
		h_ntt[u] = h[u];
	}
	Zf(to_ntt_monty)(h_ntt, logn);

	uint16_t tt[1 << 10];
	// Reduce s2 elements modulo q ([0..q-1] range).
	for (u = 0; u < n; u ++) {
		uint32_t w;
		w = (uint32_t)s2[u];
		w += Q & -(w >> 31);
		tt[u] = (uint16_t)w;
	}

	// Compute s1 = c - s2*h mod phi mod q (in tt[]).
	Zf(mq_NTT)(tt, logn);
	Zf(mq_poly_montymul_ntt)(tt, h_ntt, logn);
	Zf(mq_iNTT)(tt, logn);
	for (u = 0; u < n; u ++) {
		tt[u] = (uint16_t)Zf(mq_sub)(c[u], tt[u]);
	}

	// Normalize s1 elements into the [-q/2..q/2] range.
	for (u = 0; u < n; u ++) {
		int32_t w;
		w = (int32_t)tt[u];
		w -= (int32_t)(Q & -(((Q >> 1) - (uint32_t)w) >> 31));
		s1[u] = (int16_t)w;
	}

	// Test if the aggregate (s1,s2) vector is short enough.
	int vv = Zf(is_short)(s1, s2, logn);
	if (vv != 1) {
		return FALCON_ERR_BADSIG;
	}

	return 0;
}

/* ==================================================================== */
/* det1024 wrappers */

int falcon_det1024_keygen(shake256_context *rng, void *privkey, void *pubkey) {
	return falcon_det_keygen(rng, privkey, pubkey, FALCON_DET1024_LOGN);
}

int falcon_det1024_sign_compressed(void *sig, size_t *sig_len,
	const void *privkey, const void *data, size_t data_len) {
	return falcon_det_sign_compressed(sig, sig_len, privkey, data, data_len,
		FALCON_DET1024_LOGN);
}

int falcon_det1024_convert_compressed_to_ct(void *sig_ct,
	const void *sig_compressed, size_t sig_compressed_len) {
	return falcon_det_convert_compressed_to_ct(sig_ct, sig_compressed,
		sig_compressed_len, FALCON_DET1024_LOGN,
		FALCON_DET1024_SIG_COMPRESSED_HEADER,
		FALCON_DET1024_SIG_CT_HEADER, FALCON_DET1024_SIG_CT_SIZE);
}

int falcon_det1024_verify_compressed(const void *sig, size_t sig_len,
	const void *pubkey, const void *data, size_t data_len) {
	return falcon_det_verify_compressed(sig, sig_len, pubkey, data, data_len,
		FALCON_DET1024_LOGN, FALCON_DET1024_SIG_COMPRESSED_HEADER,
		FALCON_DET1024_PUBKEY_SIZE);
}

int falcon_det1024_verify_ct(const void *sig,
	const void *pubkey, const void *data, size_t data_len) {
	return falcon_det_verify_ct(sig, pubkey, data, data_len,
		FALCON_DET1024_LOGN, FALCON_DET1024_SIG_CT_HEADER,
		FALCON_DET1024_SIG_CT_SIZE, FALCON_DET1024_PUBKEY_SIZE);
}

int falcon_det1024_get_salt_version(const void* sig) {
	return falcon_det_get_salt_version(sig);
}

int falcon_det1024_pubkey_coeffs(uint16_t *h, const void *pubkey) {
	return falcon_det_pubkey_coeffs(h, pubkey,
		FALCON_DET1024_LOGN, FALCON_DET1024_PUBKEY_SIZE);
}

void falcon_det1024_hash_to_point_coeffs(uint16_t *c, const void *data,
	size_t data_len, uint8_t salt_version) {
	falcon_det_hash_to_point_coeffs(c, data, data_len, salt_version,
		FALCON_DET1024_LOGN);
}

int falcon_det1024_s2_coeffs(int16_t *s2, const void* sig) {
	return falcon_det_s2_coeffs(s2, sig, FALCON_DET1024_LOGN,
		FALCON_DET1024_SIG_CT_HEADER, FALCON_DET1024_SIG_CT_SIZE);
}

int falcon_det1024_s1_coeffs(int16_t *s1, const uint16_t *h,
	const uint16_t *c, const int16_t *s2) {
	return falcon_det_s1_coeffs(s1, h, c, s2, FALCON_DET1024_LOGN);
}

/* ==================================================================== */
/* det512 wrappers */

int falcon_det512_keygen(shake256_context *rng, void *privkey, void *pubkey) {
	return falcon_det_keygen(rng, privkey, pubkey, FALCON_DET512_LOGN);
}

int falcon_det512_sign_compressed(void *sig, size_t *sig_len,
	const void *privkey, const void *data, size_t data_len) {
	return falcon_det_sign_compressed(sig, sig_len, privkey, data, data_len,
		FALCON_DET512_LOGN);
}

int falcon_det512_convert_compressed_to_ct(void *sig_ct,
	const void *sig_compressed, size_t sig_compressed_len) {
	return falcon_det_convert_compressed_to_ct(sig_ct, sig_compressed,
		sig_compressed_len, FALCON_DET512_LOGN,
		FALCON_DET512_SIG_COMPRESSED_HEADER,
		FALCON_DET512_SIG_CT_HEADER, FALCON_DET512_SIG_CT_SIZE);
}

int falcon_det512_verify_compressed(const void *sig, size_t sig_len,
	const void *pubkey, const void *data, size_t data_len) {
	return falcon_det_verify_compressed(sig, sig_len, pubkey, data, data_len,
		FALCON_DET512_LOGN, FALCON_DET512_SIG_COMPRESSED_HEADER,
		FALCON_DET512_PUBKEY_SIZE);
}

int falcon_det512_verify_ct(const void *sig,
	const void *pubkey, const void *data, size_t data_len) {
	return falcon_det_verify_ct(sig, pubkey, data, data_len,
		FALCON_DET512_LOGN, FALCON_DET512_SIG_CT_HEADER,
		FALCON_DET512_SIG_CT_SIZE, FALCON_DET512_PUBKEY_SIZE);
}

int falcon_det512_get_salt_version(const void* sig) {
	return falcon_det_get_salt_version(sig);
}

int falcon_det512_pubkey_coeffs(uint16_t *h, const void *pubkey) {
	return falcon_det_pubkey_coeffs(h, pubkey,
		FALCON_DET512_LOGN, FALCON_DET512_PUBKEY_SIZE);
}

void falcon_det512_hash_to_point_coeffs(uint16_t *c, const void *data,
	size_t data_len, uint8_t salt_version) {
	falcon_det_hash_to_point_coeffs(c, data, data_len, salt_version,
		FALCON_DET512_LOGN);
}

int falcon_det512_s2_coeffs(int16_t *s2, const void* sig) {
	return falcon_det_s2_coeffs(s2, sig, FALCON_DET512_LOGN,
		FALCON_DET512_SIG_CT_HEADER, FALCON_DET512_SIG_CT_SIZE);
}

int falcon_det512_s1_coeffs(int16_t *s1, const uint16_t *h,
	const uint16_t *c, const int16_t *s2) {
	return falcon_det_s1_coeffs(s1, h, c, s2, FALCON_DET512_LOGN);
}
