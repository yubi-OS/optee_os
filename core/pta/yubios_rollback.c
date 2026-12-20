// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS anti-rollback counter PTA (ADR-038, OMN-46).
 *
 * One ABI (lib/libutee/include/pta_yubios_rollback.h), three compile-time
 * backends:
 *
 * 1 rk3588-otp (CFG_YUBIOS_RK_ROLLBACK=y, PLATFORM_FLAVOR_rk3588)
 *   OTP_S words 0x54..0x55, the Rockchip vendor U-Boot OTP_UBOOT_ROLLBACK
 *   layout. Unary from bit 0 of word 0x54, then 0x55: index = number of
 *   fused bits, capacity 64. OTP bits only go 0->1. OTP is programmed only
 *   by the attended build-time ceremony (CFG_YUBIOS_RK_ROLLBACK_TARGET > 0
 *   with CFG_YUBIOS_RK_ROLLBACK_SIMULATION=n) or by FUSE_ARM + FUSE_COMMIT
 *   in a CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK=y build. Neither is on by
 *   default.
 *
 * 2 rk3399-rpmb (CFG_YUBIOS_RK3399_ROLLBACK_RPMB=y, PLATFORM_FLAVOR_rk3399)
 *   A 16-byte record { magic, version, svn, reserved } in the RPMB FS file
 *   "yubios_rollback". RPMB is not touched at all unless the HUK comes from
 *   a programmed EFUSE1 (rk3399_sefuse_huk_is_hardware_provisioned()):
 *   until then GET/GET_STATE report index 0 with FLAG_BLOCKED_HUK. A missing
 *   or unkeyed RPMB reports index 0 with FLAG_RPMB_NO_KEY. This PTA never
 *   programs the RPMB key.
 *
 * 3 qemu-ram (CFG_YUBIOS_ROLLBACK_BACKEND_RAM=y, vexpress-qemu_armv8a)
 *   Simulated hardware words in RAM, 0 at boot, for CI.
 *
 * The simulation index ("sim") is OP-TEE core RAM state that lives for the
 * whole boot (file-scope static, single instance PTA). SIM_* commands never
 * reach a hardware write path.
 *
 * Sessions from other TAs are refused; REE clients (U-Boot with
 * TEE_LOGIN_PUBLIC, Linux /dev/tee0) are accepted.
 */

#include <crypto/crypto.h>
#include <initcall.h>
#include <inttypes.h>
#include <kernel/mutex.h>
#include <kernel/pseudo_ta.h>
#include <kernel/tee_time.h>
#include <kernel/ts_manager.h>
#include <pta_yubios_rollback.h>
#include <stdbool.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_defines.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#define BACKEND_RK3588_OTP	PTA_YUBIOS_ROLLBACK_BACKEND_RK3588_OTP
#define BACKEND_RK3399_RPMB	PTA_YUBIOS_ROLLBACK_BACKEND_RK3399_RPMB
#define BACKEND_QEMU_RAM	PTA_YUBIOS_ROLLBACK_BACKEND_QEMU_RAM

#if defined(CFG_YUBIOS_ROLLBACK_BACKEND_RAM)
#define BACKEND			BACKEND_QEMU_RAM
#define BACKEND_NAME		"qemu-ram"
#elif defined(PLATFORM_FLAVOR_rk3588) && defined(CFG_YUBIOS_RK_ROLLBACK)
#define BACKEND			BACKEND_RK3588_OTP
#define BACKEND_NAME		"rk3588-otp"
#include <drivers/rockchip_otp.h>
#elif defined(PLATFORM_FLAVOR_rk3399) && \
	defined(CFG_YUBIOS_RK3399_ROLLBACK_RPMB)
#define BACKEND			BACKEND_RK3399_RPMB
#define BACKEND_NAME		"rk3399-rpmb"
#include <rk3399_sefuse.h>
#include <tee/tee_fs.h>
#else
#error "yubios_rollback: no rollback backend for this platform"
#endif

#if defined(CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK)
#if BACKEND != BACKEND_RK3588_OTP
#error "CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK needs the rk3588-otp backend"
#endif
#define WITH_FUSE_UNLOCK	1
#else
#define WITH_FUSE_UNLOCK	0
#endif

#define PTA_NAME		"yubios.rollback.pta"

#define ROLLBACK_WORDS		2
#define ROLLBACK_CAPACITY	PTA_YUBIOS_ROLLBACK_CAPACITY

#if ROLLBACK_CAPACITY != ROLLBACK_WORDS * 32
#error "rollback capacity must match the unary word count"
#endif

#if BACKEND == BACKEND_RK3588_OTP
#define ROLLBACK_INDEX		0x54

#ifndef CFG_YUBIOS_RK_ROLLBACK_TARGET
#define CFG_YUBIOS_RK_ROLLBACK_TARGET	0
#endif
#if CFG_YUBIOS_RK_ROLLBACK_TARGET > ROLLBACK_CAPACITY
#error "CFG_YUBIOS_RK_ROLLBACK_TARGET exceeds the 64-step OTP capacity"
#endif

#ifndef CFG_YUBIOS_FW_SVN
#define CFG_YUBIOS_FW_SVN	0
#endif
#endif /* BACKEND_RK3588_OTP */

#if BACKEND == BACKEND_RK3399_RPMB
#define RPMB_FILE		"yubios_rollback"

struct rpmb_record {
	uint32_t magic;
	uint32_t version;
	uint32_t svn;
	uint32_t reserved;
};
#endif

struct rollback_state {
	bool sim_valid;
	uint32_t sim_index;
#if WITH_FUSE_UNLOCK
	bool armed;
	uint32_t arm_target;
	uint32_t arm_expected;
	uint32_t arm_challenge;
	uint32_t arm_deadline;
#endif
};

/* Persists across sessions for the whole boot; guarded by rb_mutex */
static struct rollback_state rb_state;
static struct mutex rb_mutex = MUTEX_INITIALIZER;

#if BACKEND == BACKEND_QEMU_RAM
static uint32_t ram_hw_words[ROLLBACK_WORDS];
#endif

static uint32_t unary_word(uint32_t bits)
{
	if (!bits)
		return 0;
	if (bits >= 32)
		return UINT32_MAX;
	return (UINT32_C(1) << bits) - 1;
}

static void unary_encode(uint32_t index, uint32_t *w)
{
	uint32_t rem = index;
	size_t i = 0;

	for (i = 0; i < ROLLBACK_WORDS; i++) {
		w[i] = unary_word(rem > 32 ? 32 : rem);
		rem = rem > 32 ? rem - 32 : 0;
	}
}

#if BACKEND != BACKEND_RK3399_RPMB
/* Returns the index, or -1 when the words are not a valid unary counter */
static int unary_decode(const uint32_t *w)
{
	int total = 0;
	bool open = true;
	size_t i = 0;

	for (i = 0; i < ROLLBACK_WORDS; i++) {
		uint32_t v = w[i];
		int k = 0;

		if (v & (v + 1))
			return -1;
		while (k < 32 && ((v >> k) & 1))
			k++;
		if (!open && k)
			return -1;
		if (k < 32)
			open = false;
		total += k;
	}

	return total;
}
#endif

#if BACKEND == BACKEND_RK3588_OTP
/* True when moving from @old to the encoding of @target only sets bits */
static bool unary_step_ok(const uint32_t *old, uint32_t target,
			  uint32_t *new_words)
{
	size_t i = 0;

	unary_encode(target, new_words);
	for (i = 0; i < ROLLBACK_WORDS; i++)
		if (old[i] & ~new_words[i])
			return false;
	return true;
}
#endif

#if BACKEND == BACKEND_RK3399_RPMB
#if defined(CFG_RPMB_FS)
/*
 * Reads the RPMB record. Returns TEE_SUCCESS with *present false when the
 * RPMB FS is up and the file does not exist, and
 * TEE_ERROR_STORAGE_NOT_AVAILABLE when RPMB cannot be used (no device, key
 * not programmed, no RPMB RPC path). tee_rpmb_fs_raw_open() reports both a
 * missing file and an unprogrammed key as TEE_ERROR_ITEM_NOT_FOUND, so
 * tee_rpmb_reinit() tells them apart: it succeeds only with a working,
 * keyed device.
 */
static TEE_Result rpmb_record_read(struct rpmb_record *rec, bool *present)
{
	struct tee_file_handle *fh = NULL;
	size_t len = sizeof(*rec);
	TEE_Result res = TEE_ERROR_GENERIC;

	*present = false;
	memset(rec, 0, sizeof(*rec));

	res = tee_rpmb_fs_raw_open(RPMB_FILE, false, &fh);
	if (res == TEE_ERROR_ITEM_NOT_FOUND) {
		if (tee_rpmb_reinit() == TEE_SUCCESS)
			return TEE_SUCCESS;
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	}
	if (res)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	res = rpmb_fs_ops.read(fh, 0, rec, NULL, &len);
	rpmb_fs_ops.close(&fh);
	if (res)
		return res;
	if (!len)
		return TEE_SUCCESS;
	if (len != sizeof(*rec) ||
	    rec->magic != PTA_YUBIOS_ROLLBACK_RPMB_MAGIC ||
	    rec->version != PTA_YUBIOS_ROLLBACK_RPMB_VERSION ||
	    rec->svn > ROLLBACK_CAPACITY || rec->reserved) {
		EMSG("YUBIOS_ROLLBACK rpmb record corrupt len=%zu", len);
		return TEE_ERROR_CORRUPT_OBJECT;
	}

	*present = true;
	return TEE_SUCCESS;
}

static TEE_Result rpmb_record_write(uint32_t svn)
{
	const struct rpmb_record rec = {
		.magic = PTA_YUBIOS_ROLLBACK_RPMB_MAGIC,
		.version = PTA_YUBIOS_ROLLBACK_RPMB_VERSION,
		.svn = svn,
		.reserved = 0,
	};
	struct tee_file_handle *fh = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = tee_rpmb_fs_raw_open(RPMB_FILE, false, &fh);
	if (res == TEE_ERROR_ITEM_NOT_FOUND)
		res = tee_rpmb_fs_raw_open(RPMB_FILE, true, &fh);
	if (res)
		return res;

	res = rpmb_fs_ops.write(fh, 0, &rec, NULL, sizeof(rec));
	rpmb_fs_ops.close(&fh);

	return res;
}
#else /* CFG_RPMB_FS */
static TEE_Result rpmb_record_read(struct rpmb_record *rec, bool *present)
{
	*present = false;
	memset(rec, 0, sizeof(*rec));
	return TEE_ERROR_STORAGE_NOT_AVAILABLE;
}

static TEE_Result rpmb_record_write(uint32_t svn __unused)
{
	return TEE_ERROR_STORAGE_NOT_AVAILABLE;
}
#endif /* CFG_RPMB_FS */
#endif /* BACKEND_RK3399_RPMB */

/*
 * Reads the hardware counter. @w gets the unary encoding of the index.
 * @flags gets FLAG_BLOCKED_HUK / FLAG_RPMB_NO_KEY on rk3399; in those cases
 * the index is 0 and the result is TEE_SUCCESS.
 */
static TEE_Result hw_read(uint32_t *index, uint32_t *w, uint32_t *flags)
{
	*flags = 0;
	*index = 0;
	memset(w, 0, ROLLBACK_WORDS * sizeof(uint32_t));

#if BACKEND == BACKEND_RK3588_OTP
	{
		TEE_Result res = TEE_ERROR_GENERIC;
		int idx = 0;

		res = rockchip_otp_read_secure(w, ROLLBACK_INDEX,
					       ROLLBACK_WORDS);
		if (res)
			return res;
		idx = unary_decode(w);
		if (idx < 0)
			return TEE_ERROR_CORRUPT_OBJECT;
		*index = (uint32_t)idx;
	}
#elif BACKEND == BACKEND_QEMU_RAM
	{
		int idx = unary_decode(ram_hw_words);

		if (idx < 0)
			return TEE_ERROR_CORRUPT_OBJECT;
		memcpy(w, ram_hw_words, sizeof(ram_hw_words));
		*index = (uint32_t)idx;
	}
#else /* BACKEND_RK3399_RPMB */
	{
		struct rpmb_record rec = { };
		TEE_Result res = TEE_ERROR_GENERIC;
		bool present = false;

		/* Boot safety: never touch RPMB without a hardware HUK */
		if (!rk3399_sefuse_huk_is_hardware_provisioned()) {
			*flags |= PTA_YUBIOS_ROLLBACK_FLAG_BLOCKED_HUK;
			return TEE_SUCCESS;
		}

		res = rpmb_record_read(&rec, &present);
		if (res == TEE_ERROR_STORAGE_NOT_AVAILABLE) {
			*flags |= PTA_YUBIOS_ROLLBACK_FLAG_RPMB_NO_KEY;
			return TEE_SUCCESS;
		}
		if (res)
			return res;
		if (present)
			*index = rec.svn;
		unary_encode(*index, w);
	}
#endif

	return TEE_SUCCESS;
}

/* Called with rb_mutex held */
static void sim_sync(uint32_t hw_index)
{
	if (!rb_state.sim_valid || rb_state.sim_index < hw_index) {
		rb_state.sim_index = hw_index;
		rb_state.sim_valid = true;
	}
}

#if WITH_FUSE_UNLOCK
static bool now_seconds(uint32_t *sec)
{
	TEE_Time t = { };

	if (tee_time_get_sys_time(&t))
		return false;
	*sec = t.seconds;
	return true;
}

/* Called with rb_mutex held */
static bool fuse_armed_live(void)
{
	uint32_t now = 0;

	if (!rb_state.armed)
		return false;
	if (!now_seconds(&now) || now >= rb_state.arm_deadline)
		return false;
	return true;
}

static void fuse_disarm(void)
{
	rb_state.armed = false;
	rb_state.arm_target = 0;
	rb_state.arm_expected = 0;
	rb_state.arm_deadline = 0;
	memzero_explicit(&rb_state.arm_challenge,
			 sizeof(rb_state.arm_challenge));
}
#endif

static TEE_Result cmd_get(uint32_t ptypes, TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t flags = 0;
	uint32_t hw = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	sim_sync(hw);

	params[0].value.a = hw;
	params[0].value.b = ROLLBACK_CAPACITY;
	params[1].value.a = w[0];
	params[1].value.b = w[1];

	return TEE_SUCCESS;
}

static TEE_Result cmd_get_state(uint32_t ptypes,
				TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t flags = 0;
	uint32_t hw = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	sim_sync(hw);

	flags |= PTA_YUBIOS_ROLLBACK_FLAG_SIM_SUPPORTED;
#if WITH_FUSE_UNLOCK
	flags |= PTA_YUBIOS_ROLLBACK_FLAG_FUSE_UNLOCK;
	if (fuse_armed_live())
		flags |= PTA_YUBIOS_ROLLBACK_FLAG_FUSE_ARMED;
#endif
	if (rb_state.sim_index != hw)
		flags |= PTA_YUBIOS_ROLLBACK_FLAG_SIM_ACTIVE;

	params[0].value.a = hw;
	params[0].value.b = ROLLBACK_CAPACITY;
	params[1].value.a = rb_state.sim_index;
	params[1].value.b = (flags & 0xff) |
			    SHIFT_U32(BACKEND,
				      PTA_YUBIOS_ROLLBACK_BACKEND_SHIFT);
	params[2].value.a = w[0];
	params[2].value.b = w[1];

	return TEE_SUCCESS;
}

static TEE_Result cmd_check_svn(uint32_t ptypes,
				TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t image_svn = 0;
	uint32_t use_sim = 0;
	uint32_t floor = 0;
	uint32_t flags = 0;
	uint32_t hw = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	image_svn = params[0].value.a;
	use_sim = params[0].value.b;
	if (use_sim > 1)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	sim_sync(hw);

	floor = use_sim ? rb_state.sim_index : hw;
	params[1].value.a = floor;
	params[1].value.b = image_svn < floor ? 1 : 0;

	return TEE_SUCCESS;
}

static TEE_Result cmd_sim_advance(uint32_t ptypes,
				  TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE);
	uint32_t new_words[ROLLBACK_WORDS] = { };
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t expected = 0;
	uint32_t target = 0;
	uint32_t flags = 0;
	uint32_t hw = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	target = params[0].value.a;
	expected = params[0].value.b;

	if (target > ROLLBACK_CAPACITY)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	sim_sync(hw);

	if (target < rb_state.sim_index)
		return TEE_ERROR_SECURITY;
	if (rb_state.sim_index != expected)
		return TEE_ERROR_BAD_STATE;

	/* target >= sim >= hw, so the unary step only sets bits */
	unary_encode(target, new_words);
	rb_state.sim_index = target;

	DMSG("YUBIOS_ROLLBACK sim-advance %"PRIu32" -> %"PRIu32" hw=%"PRIu32,
	     expected, target, hw);

	params[1].value.a = target;
	params[1].value.b = ROLLBACK_CAPACITY;
	params[2].value.a = new_words[0] & ~w[0];
	params[2].value.b = new_words[1] & ~w[1];

	return TEE_SUCCESS;
}

static TEE_Result cmd_sim_reset(uint32_t ptypes,
				TEE_Param params[TEE_NUM_PARAMS] __unused)
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t flags = 0;
	uint32_t hw = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;

	rb_state.sim_index = hw;
	rb_state.sim_valid = true;

	return TEE_SUCCESS;
}

#if WITH_FUSE_UNLOCK
static TEE_Result cmd_fuse_arm(uint32_t ptypes,
			       TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	uint32_t new_words[ROLLBACK_WORDS] = { };
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t challenge = 0;
	uint32_t expected = 0;
	uint32_t target = 0;
	uint32_t flags = 0;
	uint32_t now = 0;
	uint32_t hw = 0;
	int tries = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	target = params[0].value.a;
	expected = params[0].value.b;

	if (target > ROLLBACK_CAPACITY)
		return TEE_ERROR_BAD_PARAMETERS;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	sim_sync(hw);

	if (hw != expected)
		return TEE_ERROR_BAD_STATE;
	if (target <= hw || !unary_step_ok(w, target, new_words))
		return TEE_ERROR_SECURITY;

	for (tries = 0; !challenge && tries < 8; tries++) {
		res = crypto_rng_read(&challenge, sizeof(challenge));
		if (res)
			return res;
	}
	if (!challenge)
		return TEE_ERROR_GENERIC;
	if (!now_seconds(&now))
		return TEE_ERROR_GENERIC;

	rb_state.armed = true;
	rb_state.arm_target = target;
	rb_state.arm_expected = expected;
	rb_state.arm_challenge = challenge;
	rb_state.arm_deadline = now + PTA_YUBIOS_ROLLBACK_FUSE_TTL_SEC;

	IMSG("YUBIOS_ROLLBACK fuse-arm %"PRIu32" -> %"PRIu32" ttl=%d",
	     hw, target, PTA_YUBIOS_ROLLBACK_FUSE_TTL_SEC);

	params[1].value.a = challenge;
	params[1].value.b = PTA_YUBIOS_ROLLBACK_FUSE_TTL_SEC;

	return TEE_SUCCESS;
}

static TEE_Result cmd_fuse_commit(uint32_t ptypes,
				  TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE);
	uint32_t new_words[ROLLBACK_WORDS] = { };
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	bool live = false;
	uint32_t a_target = 0;
	uint32_t a_expected = 0;
	uint32_t a_challenge = 0;
	uint32_t flags = 0;
	uint32_t hw = 0;
	int idx = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Single shot: whatever happens next, this arming is consumed */
	live = fuse_armed_live();
	a_target = rb_state.arm_target;
	a_expected = rb_state.arm_expected;
	a_challenge = rb_state.arm_challenge;
	fuse_disarm();

	if (!live)
		return TEE_ERROR_BAD_STATE;
	if (params[0].value.a != a_target ||
	    params[0].value.b != a_expected ||
	    params[1].value.a != a_challenge ||
	    params[1].value.b != PTA_YUBIOS_ROLLBACK_FUSE_MAGIC)
		return TEE_ERROR_SECURITY;

	res = hw_read(&hw, w, &flags);
	if (res)
		return res;
	if (hw != a_expected)
		return TEE_ERROR_BAD_STATE;
	if (a_target <= hw || a_target > ROLLBACK_CAPACITY ||
	    !unary_step_ok(w, a_target, new_words))
		return TEE_ERROR_SECURITY;

	IMSG("YUBIOS_ROLLBACK fuse-commit %"PRIu32" -> %"PRIu32,
	     hw, a_target);
	/* rockchip_otp_write_secure() programs only the 0->1 bits */
	res = rockchip_otp_write_secure(new_words, ROLLBACK_INDEX,
					ROLLBACK_WORDS);
	if (res) {
		EMSG("YUBIOS_ROLLBACK fuse-commit write failed res=%#"PRIx32,
		     res);
		return res;
	}

	res = rockchip_otp_read_secure(w, ROLLBACK_INDEX, ROLLBACK_WORDS);
	if (res)
		return res;
	idx = unary_decode(w);
	if (idx < 0 || (uint32_t)idx != a_target) {
		EMSG("YUBIOS_ROLLBACK fuse-commit verify failed index=%d", idx);
		return TEE_ERROR_SECURITY;
	}

	rb_state.sim_index = a_target;
	rb_state.sim_valid = true;

	params[2].value.a = a_target;
	params[2].value.b = ROLLBACK_CAPACITY;

	return TEE_SUCCESS;
}
#endif /* WITH_FUSE_UNLOCK */

#if BACKEND == BACKEND_RK3399_RPMB
static TEE_Result cmd_rpmb_advance(uint32_t ptypes,
				   TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				       TEE_PARAM_TYPE_VALUE_OUTPUT,
				       TEE_PARAM_TYPE_NONE,
				       TEE_PARAM_TYPE_NONE);
	struct rpmb_record rec = { };
	TEE_Result res = TEE_SUCCESS;
	bool present = false;
	uint32_t expected = 0;
	uint32_t target = 0;
	uint32_t cur = 0;

	if (ptypes != exp)
		return TEE_ERROR_BAD_PARAMETERS;
	target = params[0].value.a;
	expected = params[0].value.b;

	if (!rk3399_sefuse_huk_is_hardware_provisioned())
		return TEE_ERROR_SECURITY;
	if (target > ROLLBACK_CAPACITY)
		return TEE_ERROR_BAD_PARAMETERS;

	res = rpmb_record_read(&rec, &present);
	if (res == TEE_ERROR_STORAGE_NOT_AVAILABLE)
		return TEE_ERROR_NO_DATA;
	if (res)
		return res;
	cur = present ? rec.svn : 0;

	if (target <= cur)
		return TEE_ERROR_SECURITY;
	if (cur != expected)
		return TEE_ERROR_BAD_STATE;

	IMSG("YUBIOS_ROLLBACK rpmb-advance %"PRIu32" -> %"PRIu32, cur, target);
	res = rpmb_record_write(target);
	if (res) {
		EMSG("YUBIOS_ROLLBACK rpmb-advance write failed res=%#"PRIx32,
		     res);
		return res;
	}

	res = rpmb_record_read(&rec, &present);
	if (res)
		return res;
	if (!present || rec.svn != target) {
		EMSG("YUBIOS_ROLLBACK rpmb-advance verify failed");
		return TEE_ERROR_SECURITY;
	}

	rb_state.sim_index = target;
	rb_state.sim_valid = true;

	params[1].value.a = target;
	params[1].value.b = ROLLBACK_CAPACITY;

	return TEE_SUCCESS;
}
#endif /* BACKEND_RK3399_RPMB */

#if BACKEND == BACKEND_RK3588_OTP
static TEE_Result ceremony_step(const uint32_t *old, uint32_t from)
{
	uint32_t target = CFG_YUBIOS_RK_ROLLBACK_TARGET;
	uint32_t w[ROLLBACK_WORDS] = { };

	if (!target || target <= from)
		return TEE_SUCCESS;

	if (!unary_step_ok(old, target, w)) {
		EMSG("YUBIOS_ROLLBACK refused: a word would clear bits");
		return TEE_ERROR_SECURITY;
	}

	IMSG("YUBIOS_ROLLBACK ceremony: %"PRIu32" -> %"PRIu32" (words 0x%08"PRIx32",0x%08"PRIx32")",
	     from, target, w[0], w[1]);

#ifdef CFG_YUBIOS_RK_ROLLBACK_SIMULATION
	IMSG("YUBIOS_ROLLBACK simulation: no OTP bit was programmed");
	return TEE_SUCCESS;
#else
	/* rockchip_otp_write_secure() programs only the 0->1 bits */
	return rockchip_otp_write_secure(w, ROLLBACK_INDEX, ROLLBACK_WORDS);
#endif
}
#endif /* BACKEND_RK3588_OTP */

static TEE_Result yubios_rollback_init(void)
{
#if BACKEND == BACKEND_RK3588_OTP
	uint32_t w[ROLLBACK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t flags = 0;
	uint32_t index = 0;

	res = hw_read(&index, w, &flags);
	if (res) {
		EMSG("YUBIOS_ROLLBACK status=unreadable res=0x%"PRIx32" words=0x%08"PRIx32",0x%08"PRIx32,
		     res, w[0], w[1]);
		return TEE_SUCCESS;
	}

	res = ceremony_step(w, index);
	if (res)
		EMSG("YUBIOS_ROLLBACK ceremony failed res=0x%"PRIx32, res);
	else if (hw_read(&index, w, &flags))
		EMSG("YUBIOS_ROLLBACK re-read failed");

	IMSG("YUBIOS_ROLLBACK otp_index=%"PRIu32"/%d words=0x%08"PRIx32",0x%08"PRIx32,
	     index, ROLLBACK_CAPACITY, w[0], w[1]);
	IMSG("YUBIOS_ROLLBACK fw_svn=%u otp_index=%"PRIu32,
	     (unsigned int)CFG_YUBIOS_FW_SVN, index);
	if ((uint32_t)CFG_YUBIOS_FW_SVN < index)
		EMSG("YUBIOS_ROLLBACK fw_svn=%u is below the OTP floor %"PRIu32,
		     (unsigned int)CFG_YUBIOS_FW_SVN, index);

	mutex_lock(&rb_mutex);
	sim_sync(index);
	mutex_unlock(&rb_mutex);
#elif BACKEND == BACKEND_QEMU_RAM
	IMSG("YUBIOS_ROLLBACK backend=%s index=0/%d", BACKEND_NAME,
	     ROLLBACK_CAPACITY);
#else
	/* RPMB needs the normal world; it is first read on a PTA call */
	IMSG("YUBIOS_ROLLBACK backend=%s huk=%s", BACKEND_NAME,
	     rk3399_sefuse_huk_is_hardware_provisioned() ?
	     "provisioned" : "blocked");
#endif

	return TEE_SUCCESS;
}
service_init(yubios_rollback_init);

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
	TEE_Result res = TEE_ERROR_NOT_IMPLEMENTED;

	mutex_lock(&rb_mutex);
	switch (cmd) {
	case PTA_YUBIOS_ROLLBACK_CMD_GET:
		res = cmd_get(ptypes, params);
		break;
	case PTA_YUBIOS_ROLLBACK_CMD_GET_STATE:
		res = cmd_get_state(ptypes, params);
		break;
	case PTA_YUBIOS_ROLLBACK_CMD_CHECK_SVN:
		res = cmd_check_svn(ptypes, params);
		break;
	case PTA_YUBIOS_ROLLBACK_CMD_SIM_ADVANCE:
		res = cmd_sim_advance(ptypes, params);
		break;
	case PTA_YUBIOS_ROLLBACK_CMD_SIM_RESET:
		res = cmd_sim_reset(ptypes, params);
		break;
#if WITH_FUSE_UNLOCK
	case PTA_YUBIOS_ROLLBACK_CMD_FUSE_ARM:
		res = cmd_fuse_arm(ptypes, params);
		break;
	case PTA_YUBIOS_ROLLBACK_CMD_FUSE_COMMIT:
		res = cmd_fuse_commit(ptypes, params);
		break;
#endif
#if BACKEND == BACKEND_RK3399_RPMB
	case PTA_YUBIOS_ROLLBACK_CMD_RPMB_ADVANCE:
		res = cmd_rpmb_advance(ptypes, params);
		break;
#endif
	default:
		res = TEE_ERROR_NOT_IMPLEMENTED;
		break;
	}
	mutex_unlock(&rb_mutex);

	return res;
}

pseudo_ta_register(.uuid = PTA_YUBIOS_ROLLBACK_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS,
		   .open_session_entry_point = open_session,
		   .invoke_command_entry_point = invoke_command);
