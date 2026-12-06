/*
 * Copyright (c) 2026 Sven Neuhaus.  All rights reserved.
 * Copyright (c) 2025 Markus Friedl.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Hybrid ML-KEM-1024 + X448 key exchange, structured like
 * kexmlkem768ecdh.c, using ML-KEM and X448 from OpenSSL >= 3.5.
 * Used for mlkem1024x448-sha512@neu.haus.
 */

#include "includes.h"

#include <sys/types.h>

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <signal.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "digest.h"
#include "ssherr.h"

#ifdef USE_MLKEM1024X448

#define MLKEM1024_ALG			"ML-KEM-1024"
#define MLKEM1024_PUBLICKEYBYTES	1568
#define MLKEM1024_CIPHERTEXTBYTES	1568
#define MLKEM1024_BYTES			32
#define X448_ALG			"X448"
#define X448_SIZE			56

/*
 * X448 shared secret of our private key and the peer's raw public key.
 * An all-zero result (low-order peer point) is rejected, RFC 7748 6.2.
 */
static int
x448_derive(EVP_PKEY *priv, const u_char *peer_pub, u_char out[X448_SIZE])
{
	EVP_PKEY *peer = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	size_t outlen = X448_SIZE, i;
	u_char acc = 0;
	int r = SSH_ERR_LIBCRYPTO_ERROR;

	if ((peer = EVP_PKEY_new_raw_public_key_ex(NULL, X448_ALG, NULL,
	    peer_pub, X448_SIZE)) == NULL) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL)) == NULL ||
	    EVP_PKEY_derive_init(ctx) != 1 ||
	    EVP_PKEY_derive_set_peer(ctx, peer) != 1 ||
	    EVP_PKEY_derive(ctx, out, &outlen) != 1 ||
	    outlen != X448_SIZE)
		goto out;
	for (i = 0; i < X448_SIZE; i++)
		acc |= out[i];
	if (acc == 0) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	r = 0;
 out:
	if (r != 0)
		explicit_bzero(out, X448_SIZE);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);
	return r;
}

int
kex_kem_mlkem1024x448_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL;
	EVP_PKEY *kem_key = NULL, *x448_key = NULL;
	u_char *cp = NULL;
	size_t need;
	int r = SSH_ERR_INTERNAL_ERROR;

	if ((buf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((kem_key = EVP_PKEY_Q_keygen(NULL, NULL, MLKEM1024_ALG)) == NULL ||
	    (x448_key = EVP_PKEY_Q_keygen(NULL, NULL, X448_ALG)) == NULL) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	need = MLKEM1024_PUBLICKEYBYTES;
	if ((r = sshbuf_reserve(buf, need, &cp)) != 0)
		goto out;
	if (EVP_PKEY_get_raw_public_key(kem_key, cp, &need) != 1 ||
	    need != MLKEM1024_PUBLICKEYBYTES) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	need = X448_SIZE;
	if ((r = sshbuf_reserve(buf, need, &cp)) != 0)
		goto out;
	if (EVP_PKEY_get_raw_public_key(x448_key, cp, &need) != 1 ||
	    need != X448_SIZE) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
#ifdef DEBUG_KEXECDH
	dump_digest("client public key mlkem1024+x448:", sshbuf_ptr(buf),
	    sshbuf_len(buf));
#endif
	/* success */
	r = 0;
	EVP_PKEY_free(kex->mlkem1024_client_key);
	EVP_PKEY_free(kex->x448_client_key);
	kex->mlkem1024_client_key = kem_key;
	kex->x448_client_key = x448_key;
	kem_key = x448_key = NULL;	/* owned by the kex */
	kex->client_pub = buf;
	buf = NULL;
 out:
	sshbuf_free(buf);
	EVP_PKEY_free(kem_key);
	EVP_PKEY_free(x448_key);
	return r;
}

int
kex_kem_mlkem1024x448_enc(struct kex *kex,
   const struct sshbuf *client_blob, struct sshbuf **server_blobp,
   struct sshbuf **shared_secretp)
{
	EVP_PKEY *kem_pub = NULL, *server_key = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	struct sshbuf *server_blob = NULL;
	struct sshbuf *buf = NULL;
	const u_char *client_pub;
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	u_char ct[MLKEM1024_CIPHERTEXTBYTES];
	u_char shared_secret[MLKEM1024_BYTES];
	u_char x448_shared[X448_SIZE];
	u_char *cp;
	size_t ctlen, sslen, need;
	int r = SSH_ERR_INTERNAL_ERROR;

	*server_blobp = NULL;
	*shared_secretp = NULL;
	memset(x448_shared, 0, sizeof(x448_shared));

	/* client_blob contains both KEM and X448 client pubkeys */
	if (sshbuf_len(client_blob) != MLKEM1024_PUBLICKEYBYTES + X448_SIZE) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	client_pub = sshbuf_ptr(client_blob);
#ifdef DEBUG_KEXECDH
	dump_digest("client public key mlkem1024+x448:", client_pub,
	    sshbuf_len(client_blob));
#endif
	if ((buf = sshbuf_new()) == NULL ||
	    (server_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/*
	 * generate and encrypt KEM key with client key; importing the
	 * public key performs the FIPS 203 encapsulation key check.
	 */
	ctlen = sizeof(ct);
	sslen = sizeof(shared_secret);
	if ((kem_pub = EVP_PKEY_new_raw_public_key_ex(NULL, MLKEM1024_ALG,
	    NULL, client_pub, MLKEM1024_PUBLICKEYBYTES)) == NULL) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_pub, NULL)) == NULL ||
	    EVP_PKEY_encapsulate_init(ctx, NULL) != 1 ||
	    EVP_PKEY_encapsulate(ctx, ct, &ctlen, shared_secret,
	    &sslen) != 1 ||
	    ctlen != sizeof(ct) || sslen != sizeof(shared_secret)) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if ((r = sshbuf_put(buf, shared_secret, sizeof(shared_secret))) != 0 ||
	    (r = sshbuf_put(server_blob, ct, sizeof(ct))) != 0)
		goto out;

	/* generate X448 key, store pubkey after ciphertext */
	if ((server_key = EVP_PKEY_Q_keygen(NULL, NULL, X448_ALG)) == NULL) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	need = X448_SIZE;
	if ((r = sshbuf_reserve(server_blob, need, &cp)) != 0)
		goto out;
	if (EVP_PKEY_get_raw_public_key(server_key, cp, &need) != 1 ||
	    need != X448_SIZE) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	/* append X448 shared key */
	if ((r = x448_derive(server_key, client_pub + MLKEM1024_PUBLICKEYBYTES,
	    x448_shared)) != 0 ||
	    (r = sshbuf_put(buf, x448_shared, sizeof(x448_shared))) != 0)
		goto out;

	if ((r = ssh_digest_buffer(kex->hash_alg, buf, hash, sizeof(hash))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("server cipher text:", ct, sizeof(ct));
	dump_digest("server kem key:", shared_secret, sizeof(shared_secret));
	dump_digest("concatenation of KEM key and X448 shared key:",
	    sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* string-encoded hash is resulting shared secret */
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* success */
	r = 0;
	*server_blobp = server_blob;
	*shared_secretp = buf;
	server_blob = NULL;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	explicit_bzero(shared_secret, sizeof(shared_secret));
	explicit_bzero(x448_shared, sizeof(x448_shared));
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(kem_pub);
	EVP_PKEY_free(server_key);
	sshbuf_free(server_blob);
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mlkem1024x448_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	u_char shared_secret[MLKEM1024_BYTES];
	u_char x448_shared[X448_SIZE];
	const u_char *ciphertext, *server_pub;
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	size_t sslen;
	int r;

	*shared_secretp = NULL;
	memset(x448_shared, 0, sizeof(x448_shared));

	if (sshbuf_len(server_blob) != MLKEM1024_CIPHERTEXTBYTES + X448_SIZE) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	ciphertext = sshbuf_ptr(server_blob);
	server_pub = ciphertext + MLKEM1024_CIPHERTEXTBYTES;
#ifdef DEBUG_KEXECDH
	dump_digest("server cipher text (dec):", ciphertext,
	    MLKEM1024_CIPHERTEXTBYTES);
#endif
	/* hash concatenation of KEM key and X448 shared key */
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	sslen = sizeof(shared_secret);
	if (kex->mlkem1024_client_key == NULL ||
	    kex->x448_client_key == NULL ||
	    (ctx = EVP_PKEY_CTX_new_from_pkey(NULL,
	    kex->mlkem1024_client_key, NULL)) == NULL ||
	    EVP_PKEY_decapsulate_init(ctx, NULL) != 1 ||
	    EVP_PKEY_decapsulate(ctx, shared_secret, &sslen,
	    ciphertext, MLKEM1024_CIPHERTEXTBYTES) != 1 ||
	    sslen != sizeof(shared_secret)) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if ((r = sshbuf_put(buf, shared_secret, sizeof(shared_secret))) != 0)
		goto out;
	if ((r = x448_derive(kex->x448_client_key, server_pub,
	    x448_shared)) != 0 ||
	    (r = sshbuf_put(buf, x448_shared, sizeof(x448_shared))) != 0)
		goto out;
	if ((r = ssh_digest_buffer(kex->hash_alg, buf,
	    hash, sizeof(hash))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("client kem key:", shared_secret, sizeof(shared_secret));
	dump_digest("concatenation of KEM key and X448 shared key:",
	    sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* success */
	r = 0;
	*shared_secretp = buf;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	explicit_bzero(shared_secret, sizeof(shared_secret));
	explicit_bzero(x448_shared, sizeof(x448_shared));
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(kex->mlkem1024_client_key);
	kex->mlkem1024_client_key = NULL;
	EVP_PKEY_free(kex->x448_client_key);
	kex->x448_client_key = NULL;
	sshbuf_free(buf);
	return r;
}
#endif	/* USE_MLKEM1024X448 */
