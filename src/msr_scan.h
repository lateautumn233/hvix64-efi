#ifndef HV_MSR_SCAN_H
#define HV_MSR_SCAN_H

/*
 * Dependency-free scanner that locates the "MSR policy" call group inside a
 * mapped hvix64.exe image.
 *
 * The hypervisor configures the default intercept policy for a handful of MSRs
 * (0x150, 0x1ae, 0x650, 0x651) with one value (0x801b) by calling the same
 * internal routine four times in a row:
 *
 *     mov edx, 0x801b            ; or a hoisted register + movzx edx, r?w
 *     mov ecx, 0x150
 *     call HvSetMsrPolicy        ; <-- this is the call we want to NOP
 *     ... ecx = 0x1ae ... call same target ...
 *     ... ecx = 0x650 ... call same target ...
 *     ... ecx = 0x651 ... call same target ...
 *
 * Byte offsets differ between Windows builds, but the shape of this group is
 * stable.  The scanner finds `mov ecx, 0x150`, derives the following call and
 * then verifies that the next three MSR constants call the same target.  That
 * makes it independent of the build's concrete RVA.
 *
 * All functions are static and use the HV_* scalar types so the same header can
 * be shared by the UEFI driver and by a host-side verifier.
 */

typedef unsigned char      HV_U8;
typedef unsigned int       HV_U32;
typedef unsigned long long HV_U64;
typedef int                HV_I32;

#ifdef HV_SCAN_DEBUG
#include <stdio.h>
#define HV_DBG(...) fprintf(stderr, __VA_ARGS__)
#else
#define HV_DBG(...)
#endif

static int HvBytesEqual(const HV_U8* a, const HV_U8* b, HV_U32 n) {
  while (n--) {
    if (*a++ != *b++) return 0;
  }
  return 1;
}

/* Read a little-endian signed 32-bit value. */
static HV_I32 HvReadRel32(const HV_U8* p) {
  return (HV_I32)((HV_U32)p[0] | ((HV_U32)p[1] << 8) |
                  ((HV_U32)p[2] << 16) | ((HV_U32)p[3] << 24));
}

static HV_U64 HvPtrToU64(const void* p) {
  return (HV_U64)(unsigned long long)p;
}

/* RVA of the call target relative to ImageBase. */
static HV_U32 HvCallTargetRva(const HV_U8* ImageBase, const HV_U8* call) {
  HV_U64 next = HvPtrToU64(call) + 5;
  HV_I32 rel = HvReadRel32(call + 1);
  HV_U64 target = next + (HV_U64)(long long)rel;
  return (HV_U32)(target - HvPtrToU64(ImageBase));
}

/*
 * p points just after `mov ecx, <msr>`.  Return the address of the call that
 * follows, accepting the handful of argument-setup instruction shapes the
 * compiler has emitted for this call.  Returns 0 if the next instruction is
 * not a recognized `call rel32`.
 */
static const HV_U8* HvCallAfterMovEcx(const HV_U8* p, HV_U32 remaining) {
  if (remaining < 1) return 0;

  /* call directly after the mov */
  if (p[0] == 0xE8) return p;

  /* REX 0F B7 /r -> movzx r32, r/m16 (mod = register, no displacement) */
  if (remaining >= 5 && p[0] >= 0x40 && p[0] <= 0x4F && p[1] == 0x0F && p[2] == 0xB7) {
    if (p[4] == 0xE8) return p + 4;
    return 0;
  }

  /* 0F B7 /r -> movzx r32, r/m16 (no REX prefix) */
  if (remaining >= 4 && p[0] == 0x0F && p[1] == 0xB7) {
    if (p[3] == 0xE8) return p + 3;
    return 0;
  }

  /* mov edx/esi/edi, 0x801b */
  if (remaining >= 6 && (p[0] == 0xBA || p[0] == 0xBE || p[0] == 0xBF) &&
      p[1] == 0x1B && p[2] == 0x80 && p[3] == 0x00 && p[4] == 0x00) {
    if (p[5] == 0xE8) return p + 5;
    return 0;
  }

  /* REX + mov r32, 0x801b */
  if (remaining >= 7 && p[0] >= 0x40 && p[0] <= 0x4F &&
      p[1] >= 0xB8 && p[1] <= 0xBF &&
      p[2] == 0x1B && p[3] == 0x80 && p[4] == 0x00 && p[5] == 0x00) {
    if (p[6] == 0xE8) return p + 6;
    return 0;
  }

  return 0;
}

/* Find `mov ecx, <msr>` (B9 imm32) within [start, end). */
static const HV_U8* HvFindMovEcx(const HV_U8* start, const HV_U8* end, HV_U32 msr) {
  HV_U8 pat[5];
  pat[0] = 0xB9;
  pat[1] = (HV_U8)(msr & 0xFF);
  pat[2] = (HV_U8)((msr >> 8) & 0xFF);
  pat[3] = (HV_U8)((msr >> 16) & 0xFF);
  pat[4] = (HV_U8)((msr >> 24) & 0xFF);
  for (const HV_U8* q = start; q + 5 <= end; q++) {
    if (HvBytesEqual(q, pat, 5)) return q;
  }
  return 0;
}

/*
 * Scan the mapped image.  TextRva/TextSize describe the executable section,
 * ImageSize bounds all reads.  On success returns the address of the 5-byte
 * call to neutralize and stores its RVA in *OutRva.  Returns 0 otherwise.
 */
static HV_U8* HvFindMsr150Call(HV_U8* ImageBase, HV_U32 TextRva, HV_U32 TextSize,
                               HV_U32 ImageSize, HV_U32* OutRva) {
  if (!ImageBase || !TextSize) return 0;
  if (TextRva > ImageSize || TextSize > ImageSize - TextRva) return 0;

  const HV_U32 textEnd = TextRva + TextSize;
  const HV_U32 msrs[3] = {0x1AE, 0x650, 0x651};

  for (HV_U32 i = TextRva; i + 5 <= textEnd; i++) {
    /* mov ecx, 0x150 */
    if (ImageBase[i] != 0xB9 || ImageBase[i + 1] != 0x50 ||
        ImageBase[i + 2] != 0x01 || ImageBase[i + 3] != 0x00 ||
        ImageBase[i + 4] != 0x00) {
      continue;
    }

    /* Require the 0x801b value to appear shortly before this mov. */
    HV_U32 backStart = (i > TextRva + 40) ? (i - 40) : TextRva;
    int hasValue = 0;
    for (HV_U32 k = backStart; k + 4 <= i; k++) {
      if (ImageBase[k] == 0x1B && ImageBase[k + 1] == 0x80 &&
          ImageBase[k + 2] == 0x00 && ImageBase[k + 3] == 0x00) {
        hasValue = 1;
        break;
      }
    }
    if (!hasValue) continue;
    HV_DBG("mov150 at 0x%X\n", i);

    const HV_U8* call = HvCallAfterMovEcx(ImageBase + i + 5, textEnd - (i + 5));
    if (!call) { HV_DBG("  no call after mov\n"); continue; }

    const HV_U32 callRva = (HV_U32)(call - (const HV_U8*)ImageBase);
    const HV_U32 target = HvCallTargetRva((const HV_U8*)ImageBase, call);
    HV_DBG("  call at 0x%X -> 0x%X textEnd=0x%X\n", callRva, target, textEnd);
    if (target < TextRva || target >= textEnd) { HV_DBG("  target out of text\n"); continue; }

    /* Verify the remaining three MSR constants call the very same target. */
    HV_U32 matches = 0;
    for (int m = 0; m < 3; m++) {
      HV_U32 winEnd = callRva + 200;
      if (winEnd > textEnd) winEnd = textEnd;
      const HV_U8* movp = HvFindMovEcx((const HV_U8*)ImageBase + callRva + 5,
                                       (const HV_U8*)ImageBase + winEnd, msrs[m]);
      if (!movp) continue;
      HV_U32 movRva = (HV_U32)(movp - (const HV_U8*)ImageBase);
      const HV_U8* c2 = HvCallAfterMovEcx(movp + 5, textEnd - (movRva + 5));
      if (c2 && HvCallTargetRva((const HV_U8*)ImageBase, c2) == target) matches++;
    }
    HV_DBG("  group matches=%u\n", matches);
    if (matches != 3) continue;

    if (OutRva) *OutRva = callRva;
    return (HV_U8*)call;
  }
  return 0;
}

#endif /* HV_MSR_SCAN_H */
