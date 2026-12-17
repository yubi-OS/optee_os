// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS anti-rollback counter on RK3588 secure OTP (ADR-038, OMN-46).
 *
 * Location: OTP_S words 0x54..0x55, the Rockchip vendor U-Boot
 * OTP_UBOOT_ROLLBACK layout (rk3588_common.h: offset 0x150 bytes, 2 words).
 * Encoding: unary (base-1) from bit 0 of word 0x54, then word 0x55, so the
 * index is the number of fused bits and the capacity is 64 steps. OTP bits
 * only go 0->1, so the index can only grow.
 *
 * Normal builds read the index at boot, log
 *   YUBIOS_ROLLBACK otp_index=<n>/64 words=0x........,0x........
 * and serve it read-only through the PTA below. They never program OTP.
 *
 * Only an attended ceremony build with CFG_YUBIOS_RK_ROLLBACK_TARGET > 0 AND
 * CFG_YUBIOS_RK_ROLLBACK_SIMULATION=n fuses bits, and only up to that baked-in
 * target: a lower or equal target is a no-op, a corrupt encoding is refused.
 */

#include <drivers/rockchip_otp.h>
#include <initcall.h>
#include <inttypes.h>
#include <kernel/pseudo_ta.h>
#include <string.h>
#include <tee_api_defines.h>
#include <tee_api_types.h>
#include <trace.h>

#define ROLLBACK_INDEX		0x54
#define ROLLBACK_WORDS		2
#define ROLLBACK_CAPACITY	(ROLLBACK_WORDS * 32)

#define PTA_YUBIOS_ROLLBACK_UUID \
	{ 0x8f3c1e2a, 0x4b6d, 0x4c1e, \
	  { 0x9a, 0x51, 0x0e, 0x7b, 0x2d, 0x46, 0xc3, 0x88 } }
#define PTA_NAME		"yubios.rollback.pta"

/* [out] value.a = index, value.b = capacity; [out] value.a/b = raw words */
#define PTA_YUBIOS_ROLLBACK_CMD_GET	0

#ifndef CFG_YUBIOS_RK_ROLLBACK_TARGET
#define CFG_YUBIOS_RK_ROLLBACK_TARGET 0
#endif

#if CFG_YUBIOS_RK_ROLLBACK_TARGET > ROLLBACK_CAPACITY
#error "CFG_YUBIOS_RK_ROLLBACK_TARGET exceeds the 64-step OTP capacity"
#endif

static uint32_t unary_word(uint32_t bits)
{
	if (!bits)
		return 0;
	if (bits >= 32)
		return UINT32_MAX;
	return (UINT32_C(1) << bits) - 1;
}

/* Returns the index, or -1 when the words are not a valid unary counter */
static int decode(const uint32_t *w)
{
	int total = 0;
	bool open = true;
	size_t i = 0;

	for (i = 0; i < ROLLBACK_WORDS; i++) {
		uint32_t v = w[i];
		int k = 0;

		if (v & (v + 1))
			return -1;
		while (k < 32 && (v >> k) & 1)
			k++;
		if (!open && k)
			return -1;
		if (k < 32)
			open = false;
		total += k;
	}

	return total;
}

static TEE_Result read_words(uint32_t *w)
{
	return rockchip_otp_read_secure(w, ROLLBACK_INDEX, ROLLBACK_WORDS);
}

static TEE_Result read_index(uint32_t *w, int *index)
{
	TEE_Result res = read_words(w);

	if (res)
		return res;
	*index = decode(w);
	if (*index < 0)
		return TEE_ERROR_CORRUPT_OBJECT;
	return TEE_SUCCESS;
}

static TEE_Result ceremony_step(const uint32_t *old, int from)
{
	uint32_t target = CFG_YUBIOS_RK_ROLLBACK_TARGET;
	uint32_t rem = target;
	uint32_t w[ROLLBACK_WORDS] = { };
	size_t i = 0;

	if (!target || (int)target <= from)
		return TEE_SUCCESS;

	for (i = 0; i < ROLLBACK_WORDS; i++) {
		w[i] = unary_word(rem > 32 ? 32 : rem);
		rem = rem > 32 ? rem - 32 : 0;
		if (old[i] & ~w[i]) {
			EMSG("YUBIOS_ROLLBACK refused: word 0x%x would clear bits",
			     ROLLBACK_INDEX + (unsigned int)i);
			return TEE_ERROR_SECURITY;
		}
	}

	IMSG("YUBIOS_ROLLBACK ceremony: %d -> %u (words 0x%08"PRIx32",0x%08"PRIx32")",
	     from, target, w[0], w[1]);

#ifdef CFG_YUBIOS_RK_ROLLBACK_SIMULATION
	IMSG("YUBIOS_ROLLBACK simulation: no OTP bit was programmed");
	return TEE_SUCCESS;
#else
	/* rockchip_otp_write_secure() programs only the 0->1 bits */
	return rockchip_otp_write_secure(w, ROLLBACK_INDEX, ROLLBACK_WORDS);
#endif
}

static TEE_Result yubios_rollback_init(void)
{
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	int index = 0;

	res = read_index(w, &index);
	if (res) {
		EMSG("YUBIOS_ROLLBACK status=unreadable res=0x%"PRIx32" words=0x%08"PRIx32",0x%08"PRIx32,
		     res, w[0], w[1]);
		return TEE_SUCCESS;
	}

	res = ceremony_step(w, index);
	if (res)
		EMSG("YUBIOS_ROLLBACK ceremony failed res=0x%"PRIx32, res);
	else if (read_index(w, &index))
		EMSG("YUBIOS_ROLLBACK re-read failed");

	IMSG("YUBIOS_ROLLBACK otp_index=%d/%d words=0x%08"PRIx32",0x%08"PRIx32,
	     index, ROLLBACK_CAPACITY, w[0], w[1]);

	return TEE_SUCCESS;
}
service_init(yubios_rollback_init);

static TEE_Result invoke_command(void *psess __unused, uint32_t cmd,
				 uint32_t ptypes,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	int index = 0;

	if (cmd != PTA_YUBIOS_ROLLBACK_CMD_GET)
		return TEE_ERROR_NOT_IMPLEMENTED;
	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = read_index(w, &index);
	if (res)
		return res;

	params[0].value.a = (uint32_t)index;
	params[0].value.b = ROLLBACK_CAPACITY;
	params[1].value.a = w[0];
	params[1].value.b = w[1];

	return TEE_SUCCESS;
}

pseudo_ta_register(.uuid = PTA_YUBIOS_ROLLBACK_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS,
		   .invoke_command_entry_point = invoke_command);
