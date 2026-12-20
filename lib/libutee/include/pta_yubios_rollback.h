/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * yubiOS anti-rollback counter PTA ABI (ADR-038, OMN-46).
 *
 * One ABI, three compile-time backends:
 *   1 rk3588-otp   OTP_S words 0x54..0x55, unary, 64 steps
 *   2 rk3399-rpmb  RPMB file "yubios_rollback", gated on an EFUSE1 HUK
 *   3 qemu-ram     RAM words initialised to 0 (vexpress-qemu_armv8a CI)
 *
 * "raw" words are always the unary encoding of the index (bit 0 of w0
 * first, then w1), whatever the backend stores, so one client decoder
 * works everywhere. The simulation index ("sim") lives in OP-TEE core RAM
 * for the whole boot and never touches hardware.
 */

#ifndef __PTA_YUBIOS_ROLLBACK_H
#define __PTA_YUBIOS_ROLLBACK_H

#define PTA_YUBIOS_ROLLBACK_UUID \
	{ 0x8f3c1e2a, 0x4b6d, 0x4c1e, \
	  { 0x9a, 0x51, 0x0e, 0x7b, 0x2d, 0x46, 0xc3, 0x88 } }

#define PTA_YUBIOS_ROLLBACK_CAPACITY		64

/*
 * GET
 * [out] value[0].a: hardware index
 * [out] value[0].b: capacity (64)
 * [out] value[1].a: raw word 0
 * [out] value[1].b: raw word 1
 */
#define PTA_YUBIOS_ROLLBACK_CMD_GET		0

/*
 * GET_STATE
 * [out] value[0].a: hardware index
 * [out] value[0].b: capacity (64)
 * [out] value[1].a: simulation index
 * [out] value[1].b: mode flags | (backend id << 8)
 * [out] value[2].a: raw word 0
 * [out] value[2].b: raw word 1
 */
#define PTA_YUBIOS_ROLLBACK_CMD_GET_STATE	1

/*
 * CHECK_SVN
 * [in]  value[0].a: image SVN
 * [in]  value[0].b: 0 = compare with hardware index, 1 = with sim index
 * [out] value[1].a: floor SVN used
 * [out] value[1].b: verdict, 0 = image_svn >= floor, 1 = downgrade
 */
#define PTA_YUBIOS_ROLLBACK_CMD_CHECK_SVN	2

/*
 * SIM_ADVANCE (RAM only, zero hardware writes)
 * [in]  value[0].a: target SVN
 * [in]  value[0].b: expected current sim SVN (compare and swap)
 * [out] value[1].a: new sim SVN
 * [out] value[1].b: capacity (64)
 * [out] value[2].a: bits of raw word 0 a real commit to target would set
 * [out] value[2].b: bits of raw word 1 a real commit to target would set
 * Errors, checked in this order: target > capacity BAD_PARAMETERS,
 * target < sim SECURITY, sim != expected BAD_STATE.
 */
#define PTA_YUBIOS_ROLLBACK_CMD_SIM_ADVANCE	3

/* SIM_RESET: no parameters, sim index = hardware index */
#define PTA_YUBIOS_ROLLBACK_CMD_SIM_RESET	4

/*
 * FUSE_ARM (rk3588 + CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK only)
 * [in]  value[0].a: target SVN
 * [in]  value[0].b: expected hardware SVN
 * [out] value[1].a: non-zero 32-bit challenge
 * [out] value[1].b: TTL in seconds (120)
 */
#define PTA_YUBIOS_ROLLBACK_CMD_FUSE_ARM	5

/*
 * FUSE_COMMIT (rk3588 + CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK only)
 * [in]  value[0].a: target SVN (as armed)
 * [in]  value[0].b: expected hardware SVN (as armed)
 * [in]  value[1].a: challenge from FUSE_ARM
 * [in]  value[1].b: PTA_YUBIOS_ROLLBACK_FUSE_MAGIC
 * [out] value[2].a: new hardware SVN
 * [out] value[2].b: capacity (64)
 */
#define PTA_YUBIOS_ROLLBACK_CMD_FUSE_COMMIT	6

/*
 * RPMB_ADVANCE (rk3399-rpmb backend only)
 * [in]  value[0].a: target SVN
 * [in]  value[0].b: expected hardware SVN
 * [out] value[1].a: new hardware SVN
 * [out] value[1].b: capacity (64)
 */
#define PTA_YUBIOS_ROLLBACK_CMD_RPMB_ADVANCE	7

/* GET_STATE value[1].b mode flags (bits 0..7) */
#define PTA_YUBIOS_ROLLBACK_FLAG_SIM_SUPPORTED	0x01
#define PTA_YUBIOS_ROLLBACK_FLAG_FUSE_UNLOCK	0x02
#define PTA_YUBIOS_ROLLBACK_FLAG_FUSE_ARMED	0x04
#define PTA_YUBIOS_ROLLBACK_FLAG_SIM_ACTIVE	0x08
#define PTA_YUBIOS_ROLLBACK_FLAG_BLOCKED_HUK	0x10
#define PTA_YUBIOS_ROLLBACK_FLAG_RPMB_NO_KEY	0x20

/* GET_STATE value[1].b bits 8..15 */
#define PTA_YUBIOS_ROLLBACK_BACKEND_SHIFT	8
#define PTA_YUBIOS_ROLLBACK_BACKEND_RK3588_OTP	1
#define PTA_YUBIOS_ROLLBACK_BACKEND_RK3399_RPMB	2
#define PTA_YUBIOS_ROLLBACK_BACKEND_QEMU_RAM	3

/* "FUSE" */
#define PTA_YUBIOS_ROLLBACK_FUSE_MAGIC		0x46555345
#define PTA_YUBIOS_ROLLBACK_FUSE_TTL_SEC	120

/* rk3399-rpmb record: { magic, version, svn, reserved } */
#define PTA_YUBIOS_ROLLBACK_RPMB_MAGIC		0x59524231
#define PTA_YUBIOS_ROLLBACK_RPMB_VERSION	1

#endif /* __PTA_YUBIOS_ROLLBACK_H */
