// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS opt-in RK3399 HUK from the secure eFuse (ADR-038, OMN-46).
 *
 * Built with CFG_YUBIOS_RK3399_SEFUSE_HUK=y or
 * CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM=y. Replaces the weak zero stub in
 * core/kernel/otp_stubs.c.
 *
 * CFG_YUBIOS_RK3399_SEFUSE_HUK=y: the HUK is four 32-bit words of EFUSE1
 * starting at CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD, read through the shared
 * rk3399_sefuse_read(). It never programs an eFuse and never falls back to
 * zeros or to the public CPU ID in EFUSE0: blank words mean "unprovisioned"
 * and the call fails, so OP-TEE logs "Secure storage will not be available"
 * and RPMB is never keyed from a public value.
 *
 * CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM=y (dry run, wins over the above): the
 * HUK is 16 random bytes drawn once per boot and held in secure RAM. It
 * exercises the HUK derivation path for one boot only.
 * rk3399_sefuse_huk_is_hardware_provisioned() stays false, so the RPMB key
 * and the RPMB rollback record are never written, and conf.mk refuses
 * CFG_RPMB_WRITE_KEY=y with this option.
 *
 * Confidentiality also depends on ROM-verified boot: without the RK3399
 * SeFuse RSA hash (words 16..23) and enable flag (word 0), any loader the
 * boot ROM starts runs in the secure world and can read EFUSE1.
 */

#include <assert.h>
#include <kernel/mutex.h>
#include <kernel/tee_common_otp.h>
#include <rk3399_sefuse.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>

#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM)
#include <crypto/crypto.h>
#endif

#define HUK_WORDS		(HW_UNIQUE_KEY_LENGTH / sizeof(uint32_t))

static_assert(HUK_WORDS == RK3399_SEFUSE_HUK_WORDS);

#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM)

static struct mutex sim_huk_mutex = MUTEX_INITIALIZER;
static uint8_t sim_huk[HW_UNIQUE_KEY_LENGTH];
static bool sim_huk_ready;

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	TEE_Result res = TEE_SUCCESS;

	if (!hwkey)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&sim_huk_mutex);
	if (!sim_huk_ready) {
		res = crypto_rng_read(sim_huk, sizeof(sim_huk));
		if (res) {
			memzero_explicit(sim_huk, sizeof(sim_huk));
			EMSG("YUBIOS_HUK status=ephemeral-sim-rng-failed");
			goto out;
		}
		sim_huk_ready = true;
		DMSG("YUBIOS_HUK status=ephemeral-sim");
	}
	memcpy(hwkey->data, sim_huk, HW_UNIQUE_KEY_LENGTH);
out:
	mutex_unlock(&sim_huk_mutex);
	return res;
}

#else /* CFG_YUBIOS_RK3399_SEFUSE_HUK */

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	uint32_t w[HUK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t acc = 0;
	size_t i = 0;

	if (!hwkey)
		return TEE_ERROR_BAD_PARAMETERS;

	res = rk3399_sefuse_read(w, RK3399_SEFUSE_HUK_WORD, HUK_WORDS);
	if (res)
		goto out;

	for (i = 0; i < HUK_WORDS; i++)
		acc |= w[i];
	if (!acc) {
		EMSG("YUBIOS_HUK status=unprovisioned sefuse_words=%u..%u",
		     RK3399_SEFUSE_HUK_WORD,
		     RK3399_SEFUSE_HUK_WORD + (unsigned int)HUK_WORDS - 1);
		res = TEE_ERROR_NO_DATA;
		goto out;
	}

	memcpy(hwkey->data, w, HW_UNIQUE_KEY_LENGTH);
	DMSG("YUBIOS_HUK status=provisioned-sefuse");
out:
	memzero_explicit(w, sizeof(w));
	return res;
}

#endif
