// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS RK3399 secure eFuse (EFUSE1) read-only status PTA
 * (ADR-038, OMN-46). ABI: lib/libutee/include/pta_yubios_rk3399_sefuse.h.
 *
 * Answers the open question from the refs doc: what an unfused RockPro64
 * holds in EFUSE1 (word 0 security flags, words 16..23 ROM key hash,
 * word 31 lock bits) and whether the HUK words are programmed. It reads
 * EFUSE1 only when invoked, never at boot, never programs a fuse, and never
 * returns the values of words 1..15 or 24..30: only a non-zero mask.
 *
 * Sessions from other TAs are refused; REE clients are accepted.
 */

#include <inttypes.h>
#include <kernel/pseudo_ta.h>
#include <kernel/ts_manager.h>
#include <pta_yubios_rk3399_sefuse.h>
#include <rk3399_sefuse.h>
#include <string_ext.h>
#include <tee_api_defines.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#define PTA_NAME		"yubios.rk3399.sefuse.pta"

static uint32_t nonzero_mask(const uint32_t *w, unsigned int first,
			     unsigned int last)
{
	uint32_t mask = 0;
	unsigned int i = 0;

	for (i = first; i <= last; i++)
		if (w[i])
			mask |= BIT32(i - first);
	return mask;
}

static uint32_t huk_state(const uint32_t *w)
{
	unsigned int nonzero = 0;
	unsigned int i = 0;

	for (i = 0; i < RK3399_SEFUSE_HUK_WORDS; i++)
		if (w[RK3399_SEFUSE_HUK_WORD + i])
			nonzero++;

	if (nonzero == RK3399_SEFUSE_HUK_WORDS)
		return PTA_YUBIOS_SEFUSE_HUK_PROVISIONED;
	if (nonzero)
		return PTA_YUBIOS_SEFUSE_HUK_PARTIAL;
#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM)
	return PTA_YUBIOS_SEFUSE_HUK_EPHEMERAL_SIM;
#else
	return PTA_YUBIOS_SEFUSE_HUK_UNPROGRAMMED;
#endif
}

static uint32_t sefuse_flags(const uint32_t *w)
{
	uint32_t flags = 0;

	if (w[0])
		flags |= PTA_YUBIOS_SEFUSE_FLAG_WORD0;
	if (nonzero_mask(w, 16, 23))
		flags |= PTA_YUBIOS_SEFUSE_FLAG_HASH;
	if (w[31])
		flags |= PTA_YUBIOS_SEFUSE_FLAG_WORD31;
#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK)
	flags |= PTA_YUBIOS_SEFUSE_FLAG_HUK_CFG;
#endif
#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM)
	flags |= PTA_YUBIOS_SEFUSE_FLAG_HUK_SIM_CFG;
#endif
#if defined(CFG_INSECURE)
	flags |= PTA_YUBIOS_SEFUSE_FLAG_INSECURE;
#endif
	return flags;
}

static TEE_Result cmd_status(uint32_t ptypes, TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[RK3399_SEFUSE_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = rk3399_sefuse_read(w, 0, RK3399_SEFUSE_WORDS);
	if (res)
		goto out;

	params[0].value.a = huk_state(w);
	params[0].value.b = sefuse_flags(w);
	params[1].value.a = w[0];
	params[1].value.b = w[31];

	DMSG("YUBIOS_SEFUSE status huk=%"PRIu32" flags=%#"PRIx32,
	     params[0].value.a, params[0].value.b);
out:
	memzero_explicit(w, sizeof(w));
	return res;
}

static TEE_Result cmd_probe_public(uint32_t ptypes,
				   TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT);
	uint32_t w[RK3399_SEFUSE_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = rk3399_sefuse_read(w, 0, RK3399_SEFUSE_WORDS);
	if (res)
		goto out;

	params[0].value.a = w[0];
	params[0].value.b = w[31];
	params[1].value.a = w[16];
	params[1].value.b = w[17];
	params[2].value.a = nonzero_mask(w, 1, 15);
	params[2].value.b = nonzero_mask(w, 24, 30);
	params[3].value.a = nonzero_mask(w, 16, 23);
	params[3].value.b = RK3399_SEFUSE_HUK_WORD;

	DMSG("YUBIOS_SEFUSE probe w0=%#"PRIx32" w31=%#"PRIx32,
	     params[0].value.a, params[0].value.b);
out:
	memzero_explicit(w, sizeof(w));
	return res;
}

static TEE_Result open_session(uint32_t ptypes __unused,
			       TEE_Param params[TEE_NUM_PARAMS] __unused,
			       void **sess_ctx __unused)
{
	/* Only REE clients (U-Boot, Linux /dev/tee0); refuse other TAs */
	if (ts_get_calling_session())
		return TEE_ERROR_ACCESS_DENIED;

	return TEE_SUCCESS;
}

static TEE_Result invoke_command(void *sess_ctx __unused, uint32_t cmd,
				 uint32_t ptypes,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	switch (cmd) {
	case PTA_YUBIOS_RK3399_SEFUSE_CMD_STATUS:
		return cmd_status(ptypes, params);
	case PTA_YUBIOS_RK3399_SEFUSE_CMD_PROBE_PUBLIC:
		return cmd_probe_public(ptypes, params);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

pseudo_ta_register(.uuid = PTA_YUBIOS_RK3399_SEFUSE_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS,
		   .open_session_entry_point = open_session,
		   .invoke_command_entry_point = invoke_command);
