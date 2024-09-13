/* gcc -DECK -Wall -O3 -fPIC -shared -o key.o lib/key.c -lcrypto */

#ifndef ARCL
#include "enc.c"
#endif

#define KDLY 1
#define KTRY 3
#define KSEC 5
#define KEXL 768
#define KXXL 9768

int radb(unsigned char *buff, int size, int sock)
{
	int rlen, leng = 0;
	struct pollfd pfds[1];
	time_t begs = time(NULL), ends = time(NULL);
	for (int x = 0; (leng < size) && ((ends - begs) < KTRY); ++x)
	{
		bzero(&(pfds), 1 * sizeof(struct pollfd));
		pfds[0].fd = sock; pfds[0].events = POLLIN;
		rlen = poll(pfds, 1, KDLY * 1000);
		ends = time(NULL);
		if ((rlen > 0) && (pfds[0].revents & POLLIN))
		{
			rlen = recv(sock, buff + leng, size - leng, 0);
			if (rlen < 1) { break; }
			leng += rlen;
		}
	}
	return leng;
}

#ifndef ECK

/* no-op */

#else

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

typedef unsigned char uchar;

void rnds(unsigned char *b, int l)
{
	int f = open("/dev/urandom", O_RDONLY);
	int r = read(f, b, l);
	if (r < 1) { /* no-op */ }
	close(f);
}

uchar *emac(char *ixno, char *iyno)
{
	char *lets = "0123456789abcdef";
	char outh[EVP_MAX_MD_SIZE*4];
	unsigned int hlen = 0;
	unsigned char data[EVP_MAX_MD_SIZE];
	EVP_MD_CTX *ctxh = EVP_MD_CTX_new();

	EVP_DigestInit_ex(ctxh, EVP_sha256(), NULL);
	EVP_DigestUpdate(ctxh, ixno, strlen(ixno));
	EVP_DigestUpdate(ctxh, iyno, strlen(iyno));
	EVP_DigestFinal_ex(ctxh, data, &hlen);
	EVP_MD_CTX_free(ctxh);

	bzero(outh, EVP_MAX_MD_SIZE*4);
	for (int x = 0; x < 32; ++x)
	{
		outh[(x*2)+0] = lets[(data[x] >> 4) & 0xf];
		outh[(x*2)+1] = lets[(data[x] >> 0) & 0xf];
	}

	return (uchar *)strdup(outh);
}

int EC_POINT_sub(const EC_GROUP *g, EC_POINT *r, const EC_POINT *p, const EC_POINT *q, BN_CTX *ctx)
{
	int good = 0;
	EC_POINT *n = EC_POINT_new(g);
	if (n == NULL) { return 0; }
	if (!EC_POINT_copy(n, q)) { goto erro; }
	if (!EC_POINT_invert(g, n, ctx)) { goto erro; }
	if (!EC_POINT_add(g, r, p, n, ctx)) { goto erro; }
	good = 1;

erro:

	EC_POINT_free(n);
	return good;
}

uchar *pnum(char *pstr, BIGNUM *bnum)
{
	char *a = BN_bn2hex(bnum);
	return (uchar *)a;
}

void ppnt(char *pstr, EC_POINT *ecpt, EC_GROUP *ecgr, BN_CTX *bctx)
{
	BIGNUM *x = BN_new();
	BIGNUM *y = BN_new();
	EC_POINT_get_affine_coordinates(ecgr, ecpt, x, y, bctx);
	char *a = BN_bn2hex(x);
	char *b = BN_bn2hex(y);
	OPENSSL_free(a);
	OPENSSL_free(b);
	BN_free(x);
	BN_free(y);
}

static BIGNUM *sclr(const EC_GROUP *ecgr, BN_CTX *bctx)
{
	const BIGNUM *gord = EC_GROUP_get0_order(ecgr);
	int olen = BN_num_bytes(gord);
	unsigned char *buf = malloc((size_t)olen);
	BIGNUM *val = BN_new();

	do
	{
		rnds(buf, olen);
		BN_bin2bn(buf, olen, val);
		BN_mod(val, val, gord, bctx);
	} while (BN_is_zero(val));

	free(buf);
	return val;
}

void ekpe(uchar **mk, uchar **cx, uchar **cy, uchar **ex, uchar **ey, uchar **mh, char *pstr, uchar *kx, uchar *ky, EC_GROUP *ecgr, BN_CTX *bctx)
{
	uchar *rn = NULL;
	uchar *mx = NULL, *my = NULL;
	BIGNUM *xpnt = NULL, *ypnt = NULL;
	BIGNUM *cxno = BN_new(), *cyno = BN_new();
	BIGNUM *exno = BN_new(), *eyno = BN_new();
	BIGNUM *mxno = BN_new(), *myno = BN_new();
	BIGNUM *mnum = sclr(ecgr, bctx);
	BIGNUM *rnum = sclr(ecgr, bctx);
	EC_POINT *cpnt = EC_POINT_new(ecgr);
	EC_POINT *epnt = EC_POINT_new(ecgr);
	EC_POINT *qpnt = EC_POINT_new(ecgr);
	EC_POINT *mpnt = EC_POINT_new(ecgr);

	BN_hex2bn(&xpnt, (char *)kx);
	BN_hex2bn(&ypnt, (char *)ky);
	EC_POINT_set_affine_coordinates(ecgr, qpnt, xpnt, ypnt, bctx);

	EC_POINT_mul(ecgr, mpnt, mnum, NULL, NULL, bctx);
	EC_POINT_mul(ecgr, cpnt, rnum, NULL, NULL, bctx);
	EC_POINT_mul(ecgr, epnt, NULL, qpnt, rnum, bctx);
	EC_POINT_add(ecgr, epnt, epnt, mpnt, bctx);

	EC_POINT_get_affine_coordinates(ecgr, mpnt, mxno, myno, bctx);
	mx = pnum(NULL, mxno);
	my = pnum(NULL, myno);
	*mh = emac((char *)mx, (char *)my);

	*mk = pnum("m", mnum);
	rn = pnum("r", rnum);

	EC_POINT_get_affine_coordinates(ecgr, epnt, exno, eyno, bctx);
	*ex = pnum(NULL, exno);
	*ey = pnum(NULL, eyno);

	EC_POINT_get_affine_coordinates(ecgr, cpnt, cxno, cyno, bctx);
	*cx = pnum(NULL, cxno);
	*cy = pnum(NULL, cyno);

	goto stop;

stop:
	OPENSSL_free(rn); OPENSSL_free(mx); OPENSSL_free(my);
	BN_free(mxno); BN_free(myno);
	BN_free(exno); BN_free(eyno); BN_free(cxno); BN_free(cyno);
	BN_free(xpnt); BN_free(ypnt); BN_free(mnum); BN_free(rnum);
	EC_POINT_free(cpnt); EC_POINT_free(epnt); EC_POINT_free(qpnt); EC_POINT_free(mpnt);
}

void ekpd(uchar **mk, uchar **sx, uchar **sy, char *pstr, uchar *cx, uchar *cy, uchar *ex, uchar *ey, uchar *mh, uchar *kn, EC_GROUP *ecgr, BN_CTX *bctx)
{
	uchar *vh = NULL;
	uchar *mn = NULL;
	uchar *mx = NULL, *my = NULL;
	BIGNUM *knum = NULL;
	BIGNUM *mkno = NULL;
	BIGNUM *cxno = NULL, *cyno = NULL;
	BIGNUM *exno = NULL, *eyno = NULL;
	BIGNUM *sxno = BN_new(), *syno = BN_new();
	BIGNUM *mxno = BN_new(), *myno = BN_new();
	EC_POINT *cpnt = EC_POINT_new(ecgr);
	EC_POINT *dpnt = EC_POINT_new(ecgr);
	EC_POINT *epnt = EC_POINT_new(ecgr);
	EC_POINT *spnt = EC_POINT_new(ecgr);
	EC_POINT *mpnt = EC_POINT_new(ecgr);

	*sx = NULL; *sy = NULL;

	if ((BN_hex2bn(&cxno, (char *)cx) <= 0) || (BN_hex2bn(&cyno, (char *)cy) <= 0)) { goto stop; }
	if (!EC_POINT_set_affine_coordinates(ecgr, cpnt, cxno, cyno, bctx)) { goto stop; }

	if ((BN_hex2bn(&exno, (char *)ex) <= 0) || (BN_hex2bn(&eyno, (char *)ey) <= 0)) { goto stop; }
	if (!EC_POINT_set_affine_coordinates(ecgr, epnt, exno, eyno, bctx)) { goto stop; }

	if (BN_hex2bn(&knum, (char *)kn) <= 0) { goto stop; }
	if (!EC_POINT_mul(ecgr, dpnt, NULL, cpnt, knum, bctx)) { goto stop; }

	if (!EC_POINT_sub(ecgr, mpnt, epnt, dpnt, bctx)) { goto stop; }
	if (EC_POINT_is_at_infinity(ecgr, mpnt) || (!EC_POINT_is_on_curve(ecgr, mpnt, bctx))) { goto stop; }
	if (!EC_POINT_get_affine_coordinates(ecgr, mpnt, mxno, myno, bctx)) { goto stop; }
	if (BN_is_zero(mxno) || BN_is_zero(myno)) { goto stop; }

	if (BN_hex2bn(&mkno, (char *)*mk) <= 0) { goto stop; }
	if (!EC_POINT_mul(ecgr, spnt, NULL, mpnt, mkno, bctx)) { goto stop; }
	if (!EC_POINT_get_affine_coordinates(ecgr, spnt, sxno, syno, bctx)) { goto stop; }

	mx = pnum(NULL, mxno);
	my = pnum(NULL, myno);
	mn = pnum("m", mkno);
	vh = emac((char *)mx, (char *)my);

	if ((strlen((char *)mh) != 64) || (strlen((char *)vh) != strlen((char *)mh)) || (strncmp((char *)vh, (char *)mh, 64) != 0))
	{
		goto stop;
	}
	else
	{
		*sx = pnum(NULL, sxno); *sy = pnum(NULL, syno);
	}

stop:
	OPENSSL_free(mn); OPENSSL_free(mx); OPENSSL_free(my); OPENSSL_free(vh);
	BN_free(mxno); BN_free(myno);
	BN_free(cxno); BN_free(cyno); BN_free(exno); BN_free(eyno);
	BN_free(sxno); BN_free(syno); BN_free(mkno); BN_free(knum);
	EC_POINT_free(cpnt); EC_POINT_free(dpnt); EC_POINT_free(epnt); EC_POINT_free(spnt); EC_POINT_free(mpnt);
}

struct keyp xchg(int sock, char *skey, char mode, int indx)
{
	int maxl = (KEXL - SUBS);

	int leng;
	uchar buff[KEXL];
	char *temp, *pnts, *pntr = (char *)buff;
	struct keyp keys;

	bzero(&keys, sizeof(struct keyp));

	uchar *ck = NULL, *cx = NULL, *cy = NULL;
	uchar *cmkn = NULL, *csxn = NULL, *csyn = NULL;
	uchar *ccxn = NULL, *ccyn = NULL, *cexn = NULL, *ceyn = NULL, *chsh = NULL;
	uchar *scxn = NULL, *scyn = NULL, *sexn = NULL, *seyn = NULL, *shsh = NULL;

	FILE *file = fopen(skey, "r"); if (file == NULL) { return keys; }
	bzero(buff, KEXL); temp = fgets(pntr, maxl, file); if (temp != NULL) { ck = (uchar *)strdup(pntr); } else { return keys; }
	bzero(buff, KEXL); temp = fgets(pntr, maxl, file); if (temp != NULL) { cx = (uchar *)strdup(pntr); } else { return keys; }
	bzero(buff, KEXL); temp = fgets(pntr, maxl, file); if (temp != NULL) { cy = (uchar *)strdup(pntr); } else { return keys; }
	fclose(file);

	BN_CTX *bctx = BN_CTX_new();
	EC_GROUP *ecgr = EC_GROUP_new_by_curve_name(NID_secp521r1);

	ekpe(&cmkn, &ccxn, &ccyn, &cexn, &ceyn, &chsh, "a->b", cx, cy, ecgr, bctx);

	bzero(buff, KEXL);
	strcat(pntr, (char *)ccxn); strcat(pntr, (char *)" ");
	strcat(pntr, (char *)ccyn); strcat(pntr, (char *)" ");
	strcat(pntr, (char *)cexn); strcat(pntr, (char *)" ");
	strcat(pntr, (char *)ceyn); strcat(pntr, (char *)" ");
	strcat(pntr, (char *)chsh); strcat(pntr, (char *)" ");

	sall(sock, buff, maxl);
	bzero(buff, KEXL);
	leng = radb(buff, maxl, sock);

	scxn = (uchar *)strdup("0"); scyn = (uchar *)strdup("0");
	sexn = (uchar *)strdup("0"); seyn = (uchar *)strdup("0");
	shsh = (uchar *)strdup("0");

	if (leng == maxl)
	{
		buff[maxl - 16] = 0; bzero(buff + (maxl - 16), 16); pnts = (char *)buff;
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(scxn); scxn = (uchar *)strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(scyn); scyn = (uchar *)strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(sexn); sexn = (uchar *)strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(seyn); seyn = (uchar *)strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(shsh); shsh = (uchar *)strdup(pnts); pnts = (temp + 1); }

		ekpd(&cmkn, &csxn, &csyn, "a<-b", scxn, scyn, sexn, seyn, shsh, ck, ecgr, bctx);

		if ((csxn == NULL) || (csyn == NULL))
		{
			printf("E: [%s]\n", shsh);
			csxn = (uchar *)strdup("0");
			csyn = (uchar *)strdup("0");
		}
		else
		{
			bzero(buff, KEXL);
			strcat(pntr, (char *)csxn); strcat(pntr, (char *)csyn);
			printf("K: [%s]\n", pntr);
			keys.klen = hexs(keys.skey, pntr, strlen(pntr));
		}
	}

	free(ck); free(cx); free(cy);
	free(cmkn); free(csxn); free(csyn);
	free(ccxn); free(ccyn); free(cexn); free(ceyn); free(chsh);
	free(scxn); free(scyn); free(sexn); free(seyn); free(shsh);

	BN_CTX_free(bctx);
	EC_GROUP_free(ecgr);

	return keys;
}

#endif

#ifdef PQK

typedef unsigned char uchar;

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#define HEXC(c) (('0' <= c && c <= '9') ? c - '0' : ('A' <= c && c <= 'F') ? (c - 'A') + 10 : ('a' <= c && c <= 'f') ? (c - 'a') + 10 : -1)

char *btoh(const unsigned char *buf, size_t len)
{
	if ((!buf) || (len < 1)) { return NULL; }

	char *hex = malloc((len * 2) + 1);
	if (!hex) { return NULL; }

	for (size_t i = 0; i < len; ++i)
	{
		snprintf(hex + (i * 2), 3, "%02x", buf[i]);
	}
	hex[len * 2] = '\0';

	return hex;
}

int htob(unsigned char **buf, const char *hex)
{
	if ((!hex) || (!buf)) { return 0; }

	size_t hexs_len = strlen(hex);
	if ((hexs_len < 1) || ((hexs_len % 2) != 0)) { return 0; }

	size_t outp_len = (hexs_len / 2);
	unsigned char *out = malloc(outp_len + 1);
	if (!out) { return 0; }

	for (size_t i = 0; i < outp_len; ++i)
	{
		int hi = HEXC(hex[(i * 2)]);
		int lo = HEXC(hex[(i * 2) + 1]);
		if ((hi < 0) || (lo < 0)) { free(out); return 0; }
		out[i] = ((hi << 4) | lo);
	}
	*buf = out;

	return outp_len;
}

int mlkem_extract_raw_keys(unsigned char **publ_out, size_t *publ_len, unsigned char **priv_out, size_t *priv_len, EVP_PKEY *pkey)
{
	size_t plen = 0;
	size_t klen = 0;
	unsigned char *publ = NULL;
	unsigned char *priv = NULL;

	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &klen)) { goto stop; }
	priv = malloc(klen);
	if ((!priv) || (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, priv, klen, &klen))) { goto stop; }

	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &plen)) { goto stop; }
	publ = malloc(plen);
	if ((!publ) || (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, publ, plen, &plen))) { goto stop; }

	*priv_out = priv;
	*priv_len = klen;

	*publ_out = publ;
	*publ_len = plen;

	return 0;

stop:
	free(priv);
	free(publ);
	return 1;
}

EVP_PKEY *mlkem_key_from_priv(const char *priv_hex)
{
	unsigned char *priv_dat = NULL;
	size_t priv_len = 0;
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;

	priv_len = htob(&priv_dat, priv_hex);
	if (!priv_len) { return NULL; }

	bld = OSSL_PARAM_BLD_new();
	if (!bld) { goto stop; }

	if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_dat, priv_len)) { goto stop; }

	params = OSSL_PARAM_BLD_to_param(bld);
	if (!params) { goto stop; }

	ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
	if ((!ctx) || (EVP_PKEY_fromdata_init(ctx) <= 0) || (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)) { EVP_PKEY_free(pkey); pkey = NULL; goto stop; }

stop:
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	EVP_PKEY_CTX_free(ctx);
	free(priv_dat);
	return pkey;
}

EVP_PKEY *mlkem_key_from_publ(const char *publ_hex)
{
	unsigned char *publ_dat = NULL;
	size_t publ_len = 0;
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;

	publ_len = htob(&publ_dat, publ_hex);
	if (!publ_len) { return NULL; }

	bld = OSSL_PARAM_BLD_new();
	if (!bld) { goto stop; }

	if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, publ_dat, publ_len)) { goto stop; }

	params = OSSL_PARAM_BLD_to_param(bld);
	if (!params) { goto stop; }

	ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
	if ((!ctx) || (EVP_PKEY_fromdata_init(ctx) <= 0) || (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0))
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
		goto stop;
	}

stop:
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	EVP_PKEY_CTX_free(ctx);
	free(publ_dat);
	return pkey;
}

char *macs(const char *hexa, const char *hexb)
{
	unsigned char *hexa_dat = NULL;
	unsigned char *hexb_dat = NULL;
	size_t hexa_len = 0;
	size_t hexb_len = 0;
	unsigned char hash_dat[EVP_MAX_MD_SIZE];
	unsigned int hash_len = 0;
	EVP_MD_CTX *hash_ctx = NULL;
	EVP_MD *hash_obj = NULL;
	char *outp_hex = NULL;

	if ((!hexa) || (!hexb)) { return NULL; }

	hexa_len = htob(&hexa_dat, hexa);
	if (!hexa_len) { goto stop; }

	hexb_len = htob(&hexb_dat, hexb);
	if (!hexb_len) { goto stop; }

	hash_obj = EVP_MD_fetch(NULL, "SHA512", NULL);
	if (!hash_obj) { goto stop; }

	hash_ctx = EVP_MD_CTX_new();
	if (!hash_ctx) { goto stop; }

	if (EVP_DigestInit_ex2(hash_ctx, hash_obj, NULL) <= 0) { goto stop; }
	if (EVP_DigestUpdate(hash_ctx, hexa_dat, hexa_len) <= 0) { goto stop; }
	if (EVP_DigestUpdate(hash_ctx, hexb_dat, hexb_len) <= 0) { goto stop; }
	if (EVP_DigestFinal_ex(hash_ctx, hash_dat, &hash_len) <= 0) { goto stop; }

	outp_hex = btoh(hash_dat, hash_len);

stop:
	free(hexa_dat);
	free(hexb_dat);
	EVP_MD_CTX_free(hash_ctx);
	EVP_MD_free(hash_obj);
	return outp_hex;
}

int encs(char **outp, char **inpt, char **skey, char mode)
{
	int rc = 1;
	unsigned char iv[16];
	EVP_CIPHER_CTX *ctx = NULL;
	unsigned char *inpt_dat = NULL;
	unsigned char *skey_dat = NULL;
	unsigned char *outp_dat = NULL;
	char *outp_hex = NULL;
	size_t inpt_len = 0;
	size_t skey_len = 0;
	int updt_len = 0;
	int finl_len = 0;

	if ((!outp) || (!inpt) || (!*inpt) || (!skey) || (!*skey)) { goto stop; }

	skey_len = htob(&skey_dat, *skey);
	if (skey_len < 32) { goto stop; }

	inpt_len = htob(&inpt_dat, *inpt);
	if (!inpt_len) { goto stop; }

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx) { goto stop; }

	if (mode == 'e')
	{
		if (RAND_bytes(iv, sizeof(iv)) != 1) { goto stop; }

		outp_dat = malloc(sizeof(iv) + inpt_len + EVP_MAX_BLOCK_LENGTH);
		if (!outp_dat) { goto stop; }

		memcpy(outp_dat, iv, sizeof(iv));

		if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, skey_dat, iv) != 1) { goto stop; }
		if (EVP_EncryptUpdate(ctx, outp_dat + sizeof(iv), &updt_len, inpt_dat, (int)inpt_len) != 1) { goto stop; }
		if (EVP_EncryptFinal_ex(ctx, outp_dat + sizeof(iv) + updt_len, &finl_len) != 1) { goto stop; }

		size_t outp_len = (sizeof(iv) + (size_t)updt_len + (size_t)finl_len);
		outp_hex = btoh(outp_dat, outp_len);
		if (!outp_hex) { goto stop; }

		free(*outp); *outp = strdup(outp_hex);
		if (!*outp) { goto stop; }

		rc = 0;
	}

	if (mode == 'd')
	{
		if (inpt_len <= sizeof(iv)) { goto stop; }

		memcpy(iv, inpt_dat, sizeof(iv));
		unsigned char *ciph_ptr = (inpt_dat + sizeof(iv));
		size_t ciph_len = (inpt_len - sizeof(iv));

		outp_dat = malloc(ciph_len + EVP_MAX_BLOCK_LENGTH);
		if (!outp_dat) { goto stop; }

		if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, skey_dat, iv) != 1) { goto stop; }
		if (EVP_DecryptUpdate(ctx, outp_dat, &updt_len, ciph_ptr, (int)ciph_len) != 1) { goto stop; }
		if (EVP_DecryptFinal_ex(ctx, outp_dat + updt_len, &finl_len) != 1) { goto stop; }

		size_t outp_len = ((size_t)updt_len + (size_t)finl_len);
		outp_hex = btoh(outp_dat, outp_len);
		if (!outp_hex) { goto stop; }

		free(*outp); *outp = strdup(outp_hex);
		if (!*outp) { goto stop; }

		rc = 0;
	}

stop:
	free(skey_dat);
	free(outp_dat);
	free(inpt_dat);
	free(outp_hex);
	EVP_CIPHER_CTX_free(ctx);
	return rc;
}

int keys(char **hash, char **ciph, char **secr, char *hexk, char mode)
{
	int rc = 1;
	EVP_PKEY *keys_ctx = NULL;
	EVP_PKEY_CTX *secr_ctx = NULL;
	unsigned char *ciph_dat = NULL;
	unsigned char *secr_dat = NULL;
	char *ciph_hex = NULL;
	char *secr_hex = NULL;
	char *hash_hex = NULL;
	size_t ciph_len = 0;
	size_t secr_len = 0;

	if (mode == 'e')
	{
		keys_ctx = mlkem_key_from_publ(hexk);
		if (!keys_ctx) { goto stop; }

		secr_ctx = EVP_PKEY_CTX_new(keys_ctx, NULL);
		if (!secr_ctx) { goto stop; }

		if (EVP_PKEY_encapsulate_init(secr_ctx, NULL) <= 0) { goto stop; }
		if (EVP_PKEY_encapsulate(secr_ctx, NULL, &ciph_len, NULL, &secr_len) <= 0) { goto stop; }

		ciph_dat = malloc(ciph_len);
		secr_dat = malloc(secr_len);
		if ((!ciph_dat) || (!secr_dat)) { goto stop; }

		if (EVP_PKEY_encapsulate(secr_ctx, ciph_dat, &ciph_len, secr_dat, &secr_len) <= 0) { goto stop; }

		ciph_hex = btoh(ciph_dat, ciph_len);
		if (!ciph_hex) { goto stop; }

		secr_hex = btoh(secr_dat, secr_len);
		if (!secr_hex) { goto stop; }

		hash_hex = macs(ciph_hex, secr_hex);
		if (!hash_hex) { goto stop; }

		free(*ciph); *ciph = strdup(ciph_hex);
		free(*secr); *secr = strdup(secr_hex);
		free(*hash); *hash = strdup(hash_hex);

		rc = 0;
	}

	if (mode == 'd')
	{
		ciph_len = htob(&ciph_dat, *ciph);
		if (!ciph_len) { goto stop; }

		keys_ctx = mlkem_key_from_priv(hexk);
		if (!keys_ctx) { goto stop; }

		secr_ctx = EVP_PKEY_CTX_new(keys_ctx, NULL);
		if (!secr_ctx) { goto stop; }

		if (EVP_PKEY_decapsulate_init(secr_ctx, NULL) <= 0) { goto stop; }
		if (EVP_PKEY_decapsulate(secr_ctx, NULL, &secr_len, ciph_dat, ciph_len) <= 0) { goto stop; }

		secr_dat = malloc(secr_len);
		if (!secr_dat) { goto stop; }

		if (EVP_PKEY_decapsulate(secr_ctx, secr_dat, &secr_len, ciph_dat, ciph_len) <= 0) { goto stop; }

		ciph_hex = btoh(ciph_dat, ciph_len);
		if (!ciph_hex) { goto stop; }

		secr_hex = btoh(secr_dat, secr_len);
		if (!secr_hex) { goto stop; }

		hash_hex = macs(ciph_hex, secr_hex);
		if (!hash_hex) { goto stop; }

		if ((hash == NULL) || (*hash == NULL) || (strlen(hash_hex) != strlen(*hash)) || (strncmp(hash_hex, *hash, strlen(*hash)) != 0)) { goto stop; }

		free(*ciph); *ciph = strdup(ciph_hex);
		free(*secr); *secr = strdup(secr_hex);
		free(*hash); *hash = strdup(hash_hex);

		rc = 0;
	}

stop:
	free(secr_hex);
	free(ciph_hex);
	free(hash_hex);
	free(secr_dat);
	free(ciph_dat);
	EVP_PKEY_CTX_free(secr_ctx);
	EVP_PKEY_free(keys_ctx);
	return rc;
}

int gens(char **priv_hex, char **publ_hex)
{
	int rc = 1;
	unsigned char *priv_dat = NULL;
	unsigned char *publ_dat = NULL;
	size_t priv_len = 0;
	size_t publ_len = 0;
	EVP_PKEY *pkey = NULL;

	pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
	if (!pkey) { goto stop; }

	mlkem_extract_raw_keys(&publ_dat, &publ_len, &priv_dat, &priv_len, pkey);

	free(*priv_hex); *priv_hex = btoh(priv_dat, priv_len);
	free(*publ_hex); *publ_hex = btoh(publ_dat, publ_len);

	rc = 0;

stop:
	free(publ_dat);
	free(priv_dat);
	EVP_PKEY_free(pkey);
	return rc;
}

struct keyp xchg(int sock, char *skey, char mode, int indx)
{
	int maxl = (KXXL - SUBS);

	int leng;
	uchar buff[KXXL];
	char *temp, *pnts, *pntr = (char *)buff;
	struct keyp keyr;

	bzero(&keyr, sizeof(struct keyp));

	char *priv0 = NULL, *publ0 = NULL;
	char *priv1 = NULL, *publ1 = NULL, *encr1 = NULL;
	char *hash1 = NULL, *ciph1 = NULL, *skey1 = NULL;
	char *encr2 = strdup("0"), *ciph2 = strdup("0"), *hash2 = strdup("0");
	char *skey2 = strdup("0"), *publ2 = strdup("0");
	char *secr3 = strdup("0"), *ciph3 = strdup("0"), *hash3 = strdup("0");
	char *secr4 = strdup("0"), *ciph4 = strdup("0"), *hash4 = strdup("0");

	FILE *file = fopen(skey, "r"); if (file == NULL) { return keyr; }
	bzero(buff, KXXL); temp = fgets(pntr, maxl, file); if (temp != NULL) { priv0 = strdup(pntr); } else { return keyr; }
	bzero(buff, KXXL); temp = fgets(pntr, maxl, file); if (temp != NULL) { publ0 = strdup(pntr); } else { return keyr; }
	fclose(file);

	priv0[strcspn(priv0, " \t\r\n")] = '\0';
	publ0[strcspn(publ0, " \t\r\n")] = '\0';

	gens(&priv1, &publ1);
	keys(&hash1, &ciph1, &skey1, publ0, 'e');
	encs(&encr1, &publ1, &skey1, 'e');

	bzero(buff, KXXL);
	strcat(pntr, encr1); strcat(pntr, " ");
	strcat(pntr, ciph1); strcat(pntr, " ");
	strcat(pntr, hash1); strcat(pntr, " ");

	sall(sock, buff, maxl);
	bzero(buff, KXXL);
	leng = radb(buff, maxl, sock);

	if (leng == maxl)
	{
		buff[maxl - 16] = 0; bzero(buff + (maxl - 16), 16); pnts = (char *)buff;
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(encr2); encr2 = strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(ciph2); ciph2 = strdup(pnts); pnts = (temp + 1); }
		temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(hash2); hash2 = strdup(pnts); pnts = (temp + 1); }

		encr2[strcspn(encr2, " \t\r\n")] = '\0';
		ciph2[strcspn(ciph2, " \t\r\n")] = '\0';
		hash2[strcspn(hash2, " \t\r\n")] = '\0';

		keys(&hash2, &ciph2, &skey2, priv0, 'd');
		encs(&publ2, &encr2, &skey2, 'd');
		keys(&hash3, &ciph3, &secr3, publ2, 'e');

		bzero(buff, KXXL);
		strcat(pntr, ciph3); strcat(pntr, " ");
		strcat(pntr, hash3); strcat(pntr, " ");

		sall(sock, buff, maxl);
		bzero(buff, KXXL);
		leng = radb(buff, maxl, sock);

		if (leng == maxl)
		{
			buff[maxl - 16] = 0; bzero(buff + (maxl - 16), 16); pnts = (char *)buff;
			temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(ciph4); ciph4 = strdup(pnts); pnts = (temp + 1); }
			temp = strchr(pnts + 3, ' '); if (temp != NULL) { *temp = 0; free(hash4); hash4 = strdup(pnts); pnts = (temp + 1); }

			ciph4[strcspn(ciph4, " \t\r\n")] = '\0';
			hash4[strcspn(hash4, " \t\r\n")] = '\0';

			keys(&hash4, &ciph4, &secr4, priv1, 'd');

			if ((secr4 == NULL) || (strlen(secr4) == 1))
			{
				printf("E: [x]\n");
			}
			else
			{
				bzero(buff, KXXL);
				if (mode == 's') { strcat(pntr, secr3); strcat(pntr, secr4); }
				if (mode == 'c') { strcat(pntr, secr4); strcat(pntr, secr3); }
				printf("K: [%s]\n", pntr);
				keyr.klen = hexs(keyr.skey, pntr, strlen(pntr));
			}
		}
	}

	free(priv0); free(publ0);
	free(priv1); free(publ1); free(encr1);
	free(hash1); free(ciph1); free(skey1);
	free(encr2); free(ciph2); free(hash2);
	free(skey2); free(publ2);
	free(secr3); free(ciph3); free(hash3);
	free(secr4); free(ciph4); free(hash4);

	return keyr;
}

#endif
