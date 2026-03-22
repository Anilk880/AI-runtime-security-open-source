#include <stdio.h>
#include <stdlib.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/err.h>

int verify_model_signature(const char *model_path,
		const char *sig_path,
		const char *pubkey_path)
{
	// -------------------------------
	// Load public key
	// -------------------------------
	FILE *fp = fopen(pubkey_path, "r");
	if (!fp) {
		perror("Public key open failed");
		return 0;
	}

	EVP_PKEY *pubkey = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
	fclose(fp);

	if (!pubkey) {
		printf("Failed to read public key\n");
		return 0;
	}

	// -------------------------------
	// Read signature file
	// -------------------------------
	FILE *f_sig = fopen(sig_path, "rb");
	if (!f_sig) {
		perror("Signature open failed");
		EVP_PKEY_free(pubkey);
		return 0;
	}

	fseek(f_sig, 0, SEEK_END);
	long sig_len = ftell(f_sig);
	rewind(f_sig);

	if (sig_len <= 0) {
		printf("Invalid signature file size\n");
		fclose(f_sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	unsigned char *sig = malloc(sig_len);
	if (!sig) {
		printf("Memory allocation failed for signature\n");
		fclose(f_sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	size_t sig_read = fread(sig, 1, sig_len, f_sig);
	fclose(f_sig);

	if (sig_read != sig_len) {
		printf("Failed to read full signature file\n");
		free(sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	// -------------------------------
	// Initialize verification context
	// -------------------------------
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	EVP_PKEY_CTX *pkey_ctx;

	if (!ctx) {
		printf("Failed to create EVP context\n");
		free(sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	if (EVP_DigestVerifyInit(ctx, &pkey_ctx, EVP_sha256(), NULL, pubkey) <= 0) {
		printf("Verify init failed\n");
		EVP_MD_CTX_free(ctx);
		free(sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	// -------------------------------
	// STREAMING model file (NO full load)
	// -------------------------------
	FILE *f_model = fopen(model_path, "rb");
	if (!f_model) {
		perror("Model open failed");
		EVP_MD_CTX_free(ctx);
		free(sig);
		EVP_PKEY_free(pubkey);
		return 0;
	}

	unsigned char buffer[4096];
	size_t bytes_read;

	while ((bytes_read = fread(buffer, 1, sizeof(buffer), f_model)) > 0) {
		if (EVP_DigestVerifyUpdate(ctx, buffer, bytes_read) <= 0) {
			printf("Verify update failed\n");
			fclose(f_model);
			EVP_MD_CTX_free(ctx);
			free(sig);
			EVP_PKEY_free(pubkey);
			return 0;
		}
	}

	fclose(f_model);

	// -------------------------------
	// Final verification
	// -------------------------------
	int ret = EVP_DigestVerifyFinal(ctx, sig, sig_len);

	// Cleanup
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pubkey);
	free(sig);

	if (ret == 1) {
		return 1; // VALID
	} else {
		return 0; // INVALID
	}
}

