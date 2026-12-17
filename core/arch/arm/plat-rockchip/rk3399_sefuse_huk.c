// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS opt-in RK3399 HUK from the secure eFuse (ADR-038, OMN-46).
 *
 * Built only with CFG_YUBIOS_RK3399_SEFUSE_HUK=y. Replaces the weak zero
 * stub in core/kernel/otp_stubs.c with four 32-bit words of EFUSE1
 * (0xfffa0000), an APB slave the RK3399 hardware restricts to the secure
 * world. It never programs an eFuse and never falls back to zeros or to the
 * public CPU ID in EFUSE0: blank words mean "unprovisioned" and the call
 * fails, so OP-TEE logs "Secure storage will not be available" and RPMB is
 * never keyed from a public value.
 *
 * Read sequence: the EFUSE0 sequence of Linux rockchip_rk3399_efuse_read()
 * (CTRL 0x0, DOUT 0x4, A_SHIFT 16, STROBE/LOAD/PGENB/STROBSFTSEL/RSB, then
 * PD|CSB standby). TRM ch. 16 describes both banks as the same 32x32 array;
 * that EFUSE1 uses the same controller registers is an assumption to confirm
 * with a read-only probe on hardware before any provisioning.
 *
 * Confidentiality also depends on ROM-verified boot: without the RK3399
 * SeFuse RSA hash (words 16..23) and enable flag (word 0), any loader the
 * boot ROM starts runs in the secure world and can read EFUSE1.
 */

#include <io.h>
#include <kernel/delay.h>
#include <kernel/mutex.h>
#include <kernel/tee_common_otp.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>
#include <util.h>

#define EFUSE_CTRL		0x0000
#define EFUSE_DOUT		0x0004
#define EFUSE_A_SHIFT		16
#define EFUSE_A_MASK		0x3ff
#define EFUSE_STROBSFTSEL	BIT32(9)
#define EFUSE_RSB		BIT32(7)
#define EFUSE_PD		BIT32(5)
#define EFUSE_PGENB		BIT32(3)
#define EFUSE_LOAD		BIT32(2)
#define EFUSE_STROBE		BIT32(1)
#define EFUSE_CSB		BIT32(0)

#define SEFUSE_WORDS		32
#define HUK_WORD		CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD
#define HUK_WORDS		(HW_UNIQUE_KEY_LENGTH / sizeof(uint32_t))

/* Keep the HUK out of the words the boot ROM documents: 0, 16..23, 31 */
#if !((HUK_WORD >= 1 && HUK_WORD + 4 <= 16) || \
      (HUK_WORD >= 24 && HUK_WORD + 4 <= 31))
#error "CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD must place 4 words in 1..15 or 24..30"
#endif

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SEFUSE_BASE, SEFUSE_SIZE);

static struct mutex sefuse_mutex = MUTEX_INITIALIZER;

static TEE_Result sefuse_read(uint32_t *out, unsigned int word,
			      unsigned int count)
{
	vaddr_t base = (vaddr_t)phys_to_virt(SEFUSE_BASE, MEM_AREA_IO_SEC,
					     SEFUSE_SIZE);
	unsigned int i = 0;

	if (!base)
		return TEE_ERROR_GENERIC;
	if (!out || !count || word + count > SEFUSE_WORDS)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&sefuse_mutex);
	io_write32(base + EFUSE_CTRL, EFUSE_LOAD | EFUSE_PGENB |
		   EFUSE_STROBSFTSEL | EFUSE_RSB);
	udelay(1);
	for (i = 0; i < count; i++) {
		io_write32(base + EFUSE_CTRL, io_read32(base + EFUSE_CTRL) |
			   EFUSE_STROBE |
			   (((word + i) & EFUSE_A_MASK) << EFUSE_A_SHIFT));
		udelay(1);
		out[i] = io_read32(base + EFUSE_DOUT);
		io_write32(base + EFUSE_CTRL, io_read32(base + EFUSE_CTRL) &
			   ~EFUSE_STROBE);
		udelay(1);
	}
	io_write32(base + EFUSE_CTRL, EFUSE_PD | EFUSE_CSB);
	mutex_unlock(&sefuse_mutex);

	return TEE_SUCCESS;
}

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	uint32_t w[HUK_WORDS] = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t acc = 0;
	size_t i = 0;

	if (!hwkey)
		return TEE_ERROR_BAD_PARAMETERS;

	res = sefuse_read(w, HUK_WORD, HUK_WORDS);
	if (res)
		goto out;

	for (i = 0; i < HUK_WORDS; i++)
		acc |= w[i];
	if (!acc) {
		EMSG("YUBIOS_HUK status=unprovisioned sefuse_words=%u..%u",
		     HUK_WORD, HUK_WORD + (unsigned int)HUK_WORDS - 1);
		res = TEE_ERROR_NO_DATA;
		goto out;
	}

	memcpy(hwkey->data, w, HW_UNIQUE_KEY_LENGTH);
	DMSG("YUBIOS_HUK status=provisioned-sefuse");
out:
	memzero_explicit(w, sizeof(w));
	return res;
}
