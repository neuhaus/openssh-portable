/* 	$OpenBSD: test_kex.c,v 1.12 2025/08/21 05:55:30 djm Exp $ */
/*
 * Regress test KEX
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../test_helper/test_helper.h"

#include "ssherr.h"
#include "ssh_api.h"
#include "sshbuf.h"
#include "packet.h"
#include "myproposal.h"
#include "log.h"
#include "kex.h"
#include "digest.h"

void kex_tests(void);
static int do_debug = 0;

static int
do_send_and_receive(struct ssh *from, struct ssh *to)
{
	u_char type;
	size_t len;
	const u_char *buf;
	int r;

	for (;;) {
		if ((r = ssh_packet_next(from, &type)) != 0) {
			fprintf(stderr, "ssh_packet_next: %s\n", ssh_err(r));
			return r;
		}
		if (type != 0)
			return 0;
		buf = ssh_output_ptr(from, &len);
		if (do_debug)
			printf("%zu", len);
		if (len == 0)
			return 0;
		if ((r = ssh_output_consume(from, len)) != 0 ||
		    (r = ssh_input_append(to, buf, len)) != 0)
			return r;
	}
}

static void
run_kex(struct ssh *client, struct ssh *server)
{
	int r = 0;

	while (!server->kex->done || !client->kex->done) {
		if (do_debug)
			printf(" S:");
		if ((r = do_send_and_receive(server, client)))
			break;
		if (do_debug)
			printf(" C:");
		if ((r = do_send_and_receive(client, server)))
			break;
	}
	if (do_debug)
		printf("done: %s\n", ssh_err(r));
	ASSERT_INT_EQ(r, 0);
	ASSERT_INT_EQ(server->kex->done, 1);
	ASSERT_INT_EQ(client->kex->done, 1);
}

static void
do_kex_with_key(char *kex, char *cipher, char *mac,
    struct sshkey *key, int keytype, int bits)
{
	struct ssh *client = NULL, *server = NULL, *server2 = NULL;
	struct sshkey *private, *public;
	struct sshbuf *state;
	struct kex_params kex_params;
	char *myproposal[PROPOSAL_MAX] = { KEX_CLIENT };
	char *keyname = NULL;

	if (key != NULL) {
		private = key;
		keytype = key->type;
	} else {
		TEST_START("sshkey_generate");
		ASSERT_INT_EQ(sshkey_generate(keytype, bits, &private), 0);
		TEST_DONE();
	}

	TEST_START("sshkey_from_private");
	ASSERT_INT_EQ(sshkey_from_private(private, &public), 0);
	TEST_DONE();

	TEST_START("ssh_init");
	memcpy(kex_params.proposal, myproposal, sizeof(myproposal));
	if (kex != NULL)
		kex_params.proposal[PROPOSAL_KEX_ALGS] = kex;
	if (cipher != NULL) {
		kex_params.proposal[PROPOSAL_ENC_ALGS_CTOS] = cipher;
		kex_params.proposal[PROPOSAL_ENC_ALGS_STOC] = cipher;
	}
	if (mac != NULL) {
		kex_params.proposal[PROPOSAL_MAC_ALGS_CTOS] = mac;
		kex_params.proposal[PROPOSAL_MAC_ALGS_STOC] = mac;
	}
	keyname = strdup(sshkey_ssh_name(private));
	ASSERT_PTR_NE(keyname, NULL);
	kex_params.proposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = keyname;
	ASSERT_INT_EQ(ssh_init(&client, 0, &kex_params), 0);
	ASSERT_INT_EQ(ssh_init(&server, 1, &kex_params), 0);
	ASSERT_PTR_NE(client, NULL);
	ASSERT_PTR_NE(server, NULL);
	TEST_DONE();

	TEST_START("ssh_add_hostkey");
	ASSERT_INT_EQ(ssh_add_hostkey(server, private), 0);
	ASSERT_INT_EQ(ssh_add_hostkey(client, public), 0);
	TEST_DONE();

	TEST_START("kex");
	run_kex(client, server);
	TEST_DONE();

	TEST_START("rekeying client");
	ASSERT_INT_EQ(kex_send_kexinit(client), 0);
	run_kex(client, server);
	TEST_DONE();

	TEST_START("rekeying server");
	ASSERT_INT_EQ(kex_send_kexinit(server), 0);
	run_kex(client, server);
	TEST_DONE();

	TEST_START("ssh_packet_get_state");
	state = sshbuf_new();
	ASSERT_PTR_NE(state, NULL);
	ASSERT_INT_EQ(ssh_packet_get_state(server, state), 0);
	ASSERT_INT_GE(sshbuf_len(state), 1);
	TEST_DONE();

	TEST_START("ssh_packet_set_state");
	server2 = NULL;
	ASSERT_INT_EQ(ssh_init(&server2, 1, NULL), 0);
	ASSERT_PTR_NE(server2, NULL);
	ASSERT_INT_EQ(ssh_add_hostkey(server2, private), 0);
	ASSERT_INT_EQ(ssh_packet_set_state(server2, state), 0);
	ASSERT_INT_EQ(sshbuf_len(state), 0);
	sshbuf_free(state);
	ASSERT_PTR_NE(server2->kex, NULL);
	/* XXX we need to set the callbacks */
#ifdef WITH_OPENSSL
	server2->kex->kex[KEX_DH_GRP1_SHA1] = kex_gen_server;
	server2->kex->kex[KEX_DH_GRP14_SHA1] = kex_gen_server;
	server2->kex->kex[KEX_DH_GRP14_SHA256] = kex_gen_server;
	server2->kex->kex[KEX_DH_GRP16_SHA512] = kex_gen_server;
	server2->kex->kex[KEX_DH_GRP18_SHA512] = kex_gen_server;
	server2->kex->kex[KEX_DH_GEX_SHA1] = kexgex_server;
	server2->kex->kex[KEX_DH_GEX_SHA256] = kexgex_server;
	server2->kex->kex[KEX_ECDH_SHA2] = kex_gen_server;
#endif /* WITH_OPENSSL */
	server2->kex->kex[KEX_C25519_SHA256] = kex_gen_server;
	server2->kex->kex[KEX_KEM_SNTRUP761X25519_SHA512] = kex_gen_server;
	server2->kex->kex[KEX_KEM_MLKEM768X25519_SHA256] = kex_gen_server;
#ifdef USE_MLKEM1024X448
	server2->kex->kex[KEX_KEM_MLKEM1024X448_SHA512] = kex_gen_server;
#endif
	server2->kex->load_host_public_key = server->kex->load_host_public_key;
	server2->kex->load_host_private_key = server->kex->load_host_private_key;
	server2->kex->sign = server->kex->sign;
	TEST_DONE();

	TEST_START("rekeying server2");
	ASSERT_INT_EQ(kex_send_kexinit(server2), 0);
	run_kex(client, server2);
	ASSERT_INT_EQ(kex_send_kexinit(client), 0);
	run_kex(client, server2);
	TEST_DONE();

	TEST_START("cleanup");
	sshkey_free(public);
	if (key == NULL)
		sshkey_free(private);
	ssh_free(client);
	ssh_free(server);
	ssh_free(server2);
	free(keyname);
	TEST_DONE();
}

#ifdef USE_MLKEM1024X448
/*
 * Check the hybrid shared secret of mlkem1024x448-sha512 by recomputing
 * it independently of kexmlkem1024x448.c, so that a bug common to both
 * sides (e.g. omitting K_PQ) cannot go unnoticed.
 */
#define T_MLKEM1024_PK		1568
#define T_MLKEM1024_CT		1568
#define T_X448			56

struct mlkem1024x448_run {
	struct kex *c, *s;
	struct sshbuf *server_blob, *ss_server, *ss_client;
};

static void
mlkem1024x448_setup(struct mlkem1024x448_run *t)
{
	memset(t, 0, sizeof(*t));
	ASSERT_PTR_NE(t->c = kex_new(), NULL);
	ASSERT_PTR_NE(t->s = kex_new(), NULL);
	t->c->hash_alg = t->s->hash_alg =
	    kex_hash_from_name(KEX_MLKEM1024X448_SHA512);
	ASSERT_INT_EQ(t->c->hash_alg, SSH_DIGEST_SHA512);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_keypair(t->c), 0);
	ASSERT_SIZE_T_EQ(sshbuf_len(t->c->client_pub),
	    T_MLKEM1024_PK + T_X448);
}

static void
mlkem1024x448_cleanup(struct mlkem1024x448_run *t)
{
	kex_free(t->c);
	kex_free(t->s);
	sshbuf_free(t->server_blob);
	sshbuf_free(t->ss_server);
	sshbuf_free(t->ss_client);
	memset(t, 0, sizeof(*t));
}

/* expected = string(SHA-512(K_PQ || K_CL)), via OpenSSL directly */
static struct sshbuf *
mlkem1024x448_expected(struct kex *c, const struct sshbuf *server_blob)
{
	const u_char *ct = sshbuf_ptr(server_blob);
	u_char k[32 + T_X448], h[64];
	size_t klen = 32;
	unsigned int hlen = sizeof(h);
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *peer;
	struct sshbuf *ret;

	/* K_PQ: ML-KEM-1024 decapsulation with the client's private key */
	ASSERT_PTR_NE(c->mlkem1024_client_key, NULL);
	ASSERT_PTR_NE(ctx = EVP_PKEY_CTX_new_from_pkey(NULL,
	    c->mlkem1024_client_key, NULL), NULL);
	ASSERT_INT_EQ(EVP_PKEY_decapsulate_init(ctx, NULL), 1);
	ASSERT_INT_EQ(EVP_PKEY_decapsulate(ctx, k, &klen,
	    ct, T_MLKEM1024_CT), 1);
	ASSERT_SIZE_T_EQ(klen, 32);
	EVP_PKEY_CTX_free(ctx);

	/* K_CL: X448 with the server's public key */
	ASSERT_PTR_NE(c->x448_client_key, NULL);
	ASSERT_PTR_NE(peer = EVP_PKEY_new_raw_public_key_ex(NULL, "X448",
	    NULL, ct + T_MLKEM1024_CT, T_X448), NULL);
	ASSERT_PTR_NE(ctx = EVP_PKEY_CTX_new_from_pkey(NULL,
	    c->x448_client_key, NULL), NULL);
	ASSERT_INT_EQ(EVP_PKEY_derive_init(ctx), 1);
	ASSERT_INT_EQ(EVP_PKEY_derive_set_peer(ctx, peer), 1);
	klen = T_X448;
	ASSERT_INT_EQ(EVP_PKEY_derive(ctx, k + 32, &klen), 1);
	ASSERT_SIZE_T_EQ(klen, T_X448);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);

	ASSERT_INT_EQ(EVP_Digest(k, sizeof(k), h, &hlen, EVP_sha512(),
	    NULL), 1);
	ASSERT_U_INT_EQ(hlen, 64);
	ASSERT_PTR_NE(ret = sshbuf_new(), NULL);
	ASSERT_INT_EQ(sshbuf_put_string(ret, h, hlen), 0);
	explicit_bzero(k, sizeof(k));
	return ret;
}

static void
mlkem1024x448_secret_tests(void)
{
	struct mlkem1024x448_run t;
	struct sshbuf *expected, *b;
	u_char *cp;
	size_t i;
	/* small-order X448 u-coordinates: 0 and 1 (RFC 7748 6.2) */
	const u_char lowu[2] = { 0, 1 };

	TEST_START("mlkem1024x448 shared secret = H(K_PQ || K_CL)");
	mlkem1024x448_setup(&t);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
	    &t.server_blob, &t.ss_server), 0);
	ASSERT_SIZE_T_EQ(sshbuf_len(t.server_blob), T_MLKEM1024_CT + T_X448);
	expected = mlkem1024x448_expected(t.c, t.server_blob);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_dec(t.c, t.server_blob,
	    &t.ss_client), 0);
	ASSERT_SIZE_T_EQ(sshbuf_len(expected), 4 + 64);
	ASSERT_INT_EQ(sshbuf_equals(t.ss_server, expected), 0);
	ASSERT_INT_EQ(sshbuf_equals(t.ss_client, expected), 0);
	/* client's ephemeral keys are consumed by dec */
	ASSERT_PTR_EQ(t.c->mlkem1024_client_key, NULL);
	ASSERT_PTR_EQ(t.c->x448_client_key, NULL);
	sshbuf_free(expected);
	mlkem1024x448_cleanup(&t);
	TEST_DONE();

	TEST_START("mlkem1024x448 tampered ciphertext changes secret");
	mlkem1024x448_setup(&t);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
	    &t.server_blob, &t.ss_server), 0);
	ASSERT_PTR_NE(cp = sshbuf_mutable_ptr(t.server_blob), NULL);
	cp[100] ^= 0x01;	/* inside the ML-KEM ciphertext */
	/* ML-KEM implicit rejection: decaps succeeds with another K_PQ */
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_dec(t.c, t.server_blob,
	    &t.ss_client), 0);
	ASSERT_INT_NE(sshbuf_equals(t.ss_client, t.ss_server), 0);
	mlkem1024x448_cleanup(&t);
	TEST_DONE();

	TEST_START("mlkem1024x448 small-order X448 keys rejected");
	for (i = 0; i < sizeof(lowu); i++) {
		/* client side: server sends a small-order point */
		mlkem1024x448_setup(&t);
		ASSERT_INT_EQ(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
		    &t.server_blob, &t.ss_server), 0);
		ASSERT_PTR_NE(cp = sshbuf_mutable_ptr(t.server_blob), NULL);
		memset(cp + T_MLKEM1024_CT, 0, T_X448);
		cp[T_MLKEM1024_CT] = lowu[i];
		ASSERT_INT_NE(kex_kem_mlkem1024x448_dec(t.c, t.server_blob,
		    &t.ss_client), 0);
		ASSERT_PTR_EQ(t.ss_client, NULL);
		mlkem1024x448_cleanup(&t);
		/* server side: client sends a small-order point */
		mlkem1024x448_setup(&t);
		ASSERT_PTR_NE(cp = sshbuf_mutable_ptr(t.c->client_pub), NULL);
		memset(cp + T_MLKEM1024_PK, 0, T_X448);
		cp[T_MLKEM1024_PK] = lowu[i];
		ASSERT_INT_NE(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
		    &t.server_blob, &t.ss_server), 0);
		ASSERT_PTR_EQ(t.server_blob, NULL);
		ASSERT_PTR_EQ(t.ss_server, NULL);
		mlkem1024x448_cleanup(&t);
	}
	TEST_DONE();

	TEST_START("mlkem1024x448 invalid client ML-KEM key rejected");
	mlkem1024x448_setup(&t);
	ASSERT_PTR_NE(cp = sshbuf_mutable_ptr(t.c->client_pub), NULL);
	cp[0] = 0xff;		/* first 12-bit coefficient = 0xfff >= q */
	cp[1] |= 0x0f;
	ASSERT_INT_NE(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
	    &t.server_blob, &t.ss_server), 0);
	ASSERT_PTR_EQ(t.server_blob, NULL);
	mlkem1024x448_cleanup(&t);
	TEST_DONE();

	TEST_START("mlkem1024x448 wrong message lengths rejected");
	mlkem1024x448_setup(&t);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
	    &t.server_blob, &t.ss_server), 0);
	sshbuf_free(t.ss_server);
	t.ss_server = NULL;
	/* client message one byte short, and one byte long */
	ASSERT_PTR_NE(b = sshbuf_from(sshbuf_ptr(t.c->client_pub),
	    sshbuf_len(t.c->client_pub) - 1), NULL);
	ASSERT_INT_NE(kex_kem_mlkem1024x448_enc(t.s, b, &expected,
	    &t.ss_server), 0);
	sshbuf_free(b);
	ASSERT_PTR_NE(b = sshbuf_new(), NULL);
	ASSERT_INT_EQ(sshbuf_putb(b, t.c->client_pub), 0);
	ASSERT_INT_EQ(sshbuf_put_u8(b, 0), 0);
	ASSERT_INT_NE(kex_kem_mlkem1024x448_enc(t.s, b, &expected,
	    &t.ss_server), 0);
	sshbuf_free(b);
	/* server message one byte short, and one byte long */
	ASSERT_PTR_NE(b = sshbuf_from(sshbuf_ptr(t.server_blob),
	    sshbuf_len(t.server_blob) - 1), NULL);
	ASSERT_INT_NE(kex_kem_mlkem1024x448_dec(t.c, b, &t.ss_client), 0);
	sshbuf_free(b);
	mlkem1024x448_cleanup(&t);
	mlkem1024x448_setup(&t);
	ASSERT_INT_EQ(kex_kem_mlkem1024x448_enc(t.s, t.c->client_pub,
	    &t.server_blob, &t.ss_server), 0);
	ASSERT_PTR_NE(b = sshbuf_new(), NULL);
	ASSERT_INT_EQ(sshbuf_putb(b, t.server_blob), 0);
	ASSERT_INT_EQ(sshbuf_put_u8(b, 0), 0);
	ASSERT_INT_NE(kex_kem_mlkem1024x448_dec(t.c, b, &t.ss_client), 0);
	sshbuf_free(b);
	mlkem1024x448_cleanup(&t);
	TEST_DONE();
}
#endif /* USE_MLKEM1024X448 */

static void
do_kex(char *kex)
{
	struct sshkey *key = NULL;
	char name[256];

	if (test_is_benchmark()) {
		snprintf(name, sizeof(name), "generate %s", kex);
		TEST_START(name);
		ASSERT_INT_EQ(sshkey_generate(KEY_ED25519, 0, &key), 0);
		TEST_DONE();
		snprintf(name, sizeof(name), "KEX %s", kex);
		BENCH_START(name);
		/*
		 * NB. use a cipher/MAC here that requires minimal bits from
		 * the KEX to avoid DH-GEX taking forever.
		 */
		do_kex_with_key(kex, "aes128-ctr", "hmac-sha2-256", key,
		    KEY_ED25519, 256);
		BENCH_FINISH("kex");
		sshkey_free(key);
		return;
	}

#ifdef WITH_OPENSSL
	do_kex_with_key(kex, NULL, NULL, NULL, KEY_RSA, 2048);
	do_kex_with_key(kex, NULL, NULL, NULL, KEY_ECDSA, 256);
#endif /* WITH_OPENSSL */
	do_kex_with_key(kex, NULL, NULL, NULL, KEY_ED25519, 256);
}

void
kex_tests(void)
{
	do_kex("curve25519-sha256");
#ifdef WITH_OPENSSL
	do_kex("ecdh-sha2-nistp256");
	do_kex("ecdh-sha2-nistp384");
	do_kex("ecdh-sha2-nistp521");
	do_kex("diffie-hellman-group-exchange-sha256");
	do_kex("diffie-hellman-group-exchange-sha1");
	do_kex("diffie-hellman-group14-sha1");
	do_kex("diffie-hellman-group1-sha1");
	if (test_is_benchmark()) {
		do_kex("diffie-hellman-group14-sha256");
		do_kex("diffie-hellman-group16-sha512");
		do_kex("diffie-hellman-group18-sha512");
	}
# ifdef USE_MLKEM768X25519
	do_kex("mlkem768x25519-sha256");
# endif /* USE_MLKEM768X25519 */
# ifdef USE_SNTRUP761X25519
	do_kex("sntrup761x25519-sha512");
# endif /* USE_SNTRUP761X25519 */
# ifdef USE_MLKEM1024X448
	if (kex_name_valid(KEX_MLKEM1024X448_SHA512)) {
		do_kex(KEX_MLKEM1024X448_SHA512);
		if (!test_is_benchmark())
			mlkem1024x448_secret_tests();
	}
# endif /* USE_MLKEM1024X448 */
#endif /* WITH_OPENSSL */
}
