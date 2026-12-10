#ifndef HV_MSR_SCAN_H
#define HV_MSR_SCAN_H

/*
 * Dependency-free scanner that locates the MSR 0x150 policy call group and the
 * static MSR policy tables inside a mapped hvix64.exe image.
 *
 * Background:
 *   In hvix64.exe's static MSR policy tables, MSR 0x150 (IA32_OC_MAILBOX)
 *   starts with policy 0x800B (RootR=3 pass-through, RootW=1 #GP intercept).
 *   During startup initialization, the hypervisor checks IA32_OVERCLOCKING_STATUS
 *   (MSR 0x195) bit 1 (Undervolt Protection) and only calls HvSetMsrPolicy to
 *   upgrade 0x150, 0x1ae, 0x650, and 0x651 to 0x801B (RootR=3, RootW=3) when
 *   UVP is enabled:
 *
 *     mov r13d, 0x801b
 *     mov ecx, 0x150
 *     movzx edx, r13w
 *     call HvSetMsrPolicy        ; <-- located to identify HvSetMsrPolicy
 *     ... ecx = 0x1ae ... call same target ...
 *     ... ecx = 0x650 ... call same target ...
 *     ... ecx = 0x651 ... call same target ...
 *
 *   Instead of NOPing that call (which prevents unlocking WRMSR 0x150 when UVP
 *   is enabled and does nothing when UVP is disabled), we follow the call target
 *   to HvSetMsrPolicy, extract the three static MSR tables (RangeTable,
 *   PolicyTable, CpuMaskTable), and patch the policy entries for 0x150, 0x1ae,
 *   0x650, and 0x651 directly to 0x801B (and CpuMask |= 0x6) in memory.
 *
 * All functions are static and use the HV_* scalar types so the same header can
 * be shared by the UEFI driver and by a host-side verifier.
 */

typedef unsigned char      HV_U8;
typedef unsigned short     HV_U16;
typedef unsigned int       HV_U32;
typedef unsigned long long HV_U64;
typedef int                HV_I32;

#define HV_MSR_POLICY_PASS_THROUGH 0x801BU
#define HV_MSR_CPUMASK_ALL_INTEL   0x6ULL

typedef struct {
  HV_U32 CallRva;          /* RVA of `call HvSetMsrPolicy` for 0x150 */
  HV_U32 SetPolicyFnRva;   /* RVA of HvSetMsrPolicy */
  HV_U32 RangeTableRva;    /* RVA of struct { u32 start, end; }[] */
  HV_U32 PolicyTableRva;   /* RVA of uint16_t[] policy table */
  HV_U32 CpuMaskTableRva;  /* RVA of uint64_t[] CPU mask table (0 if absent) */
  HV_U32 EntryCount;       /* Number of entries in each table */
} HV_MSR_TABLES;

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

static HV_U16 HvReadU16(const HV_U8* p) {
  return (HV_U16)((HV_U16)p[0] | ((HV_U16)p[1] << 8));
}

static HV_U32 HvReadU32(const HV_U8* p) {
  return (HV_U32)p[0] | ((HV_U32)p[1] << 8) |
         ((HV_U32)p[2] << 16) | ((HV_U32)p[3] << 24);
}

static HV_U64 HvReadU64(const HV_U8* p) {
  return (HV_U64)HvReadU32(p) | ((HV_U64)HvReadU32(p + 4) << 32);
}

/* Read a little-endian signed 32-bit value. */
static HV_I32 HvReadRel32(const HV_U8* p) {
  return (HV_I32)HvReadU32(p);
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
  if (remaining < 5) return 0;

  /* call directly after the mov */
  if (p[0] == 0xE8) return p;

  /* REX 0F B7 /r -> movzx r32, r/m16 (mod = register, no displacement) */
  if (remaining >= 9 && p[0] >= 0x40 && p[0] <= 0x4F && p[1] == 0x0F && p[2] == 0xB7) {
    if (p[4] == 0xE8) return p + 4;
    return 0;
  }

  /* 0F B7 /r -> movzx r32, r/m16 (no REX prefix) */
  if (remaining >= 8 && p[0] == 0x0F && p[1] == 0xB7) {
    if (p[3] == 0xE8) return p + 3;
    return 0;
  }

  /* mov edx/esi/edi, 0x801b */
  if (remaining >= 10 && (p[0] == 0xBA || p[0] == 0xBE || p[0] == 0xBF) &&
      p[1] == 0x1B && p[2] == 0x80 && p[3] == 0x00 && p[4] == 0x00) {
    if (p[5] == 0xE8) return p + 5;
    return 0;
  }

  /* REX + mov r32, 0x801b */
  if (remaining >= 11 && p[0] >= 0x40 && p[0] <= 0x4F &&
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
 * `call HvSetMsrPolicy` for 0x150 and stores its RVA in *OutRva.  Returns 0
 * otherwise.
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

/*
 * Binary search RangeTable[0 .. EntryCount - 1] (struct { u32 start, end; }[])
 * for an entry containing Msr.  Returns 1 and stores the index in *OutIdx on
 * success, 0 otherwise.
 */
static int HvFindMsrRangeIndex(const HV_U8* ImageBase, HV_U32 RangeTableRva,
                               HV_U32 EntryCount, HV_U32 Msr, HV_U32* OutIdx) {
  if (!ImageBase || !EntryCount) return 0;
  HV_U32 lo = 0;
  HV_U32 hi = EntryCount - 1;
  while (lo <= hi) {
    HV_U32 mid = lo + (hi - lo) / 2;
    const HV_U8* ent = ImageBase + RangeTableRva + (HV_U64)mid * 8;
    HV_U32 start = HvReadU32(ent);
    HV_U32 end = HvReadU32(ent + 4);
    if (Msr >= start && Msr <= end) {
      if (OutIdx) *OutIdx = mid;
      return 1;
    }
    if (Msr < start) {
      if (mid == 0) break;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  return 0;
}

static int HvCheckAllTargetMsrs(const HV_U8* ImageBase, HV_U32 RangeTableRva,
                                HV_U32 EntryCount, HV_U32 IdxOut[4]) {
  static const HV_U32 targets[4] = {0x150U, 0x1AEU, 0x650U, 0x651U};
  for (int i = 0; i < 4; i++) {
    if (!HvFindMsrRangeIndex(ImageBase, RangeTableRva, EntryCount, targets[i], &IdxOut[i])) {
      return 0;
    }
  }
  return 1;
}

/* Validate [base + scale*idx + disp32] encoding where scaleLog2 in {1, 3}. */
static int HvHasScaledSibIndex(HV_U8 rex, HV_U8 modrm, HV_U8 sib, HV_U8 scaleLog2) {
  if ((modrm & 0xC7U) != 0x84U) return 0;
  if ((sib >> 6) != scaleLog2) return 0;
  if ((rex & 0x02U) == 0 && ((sib >> 3) & 0x07U) == 0x04U) return 0;
  return 1;
}

/*
 * Parse HvSetMsrPolicy at SetPolicyFnRva to locate RangeTable, PolicyTable,
 * CpuMaskTable, and EntryCount.  SetPolicyFnSize may be 0 if .pdata is absent.
 * Returns 1 on success and populates *Out; returns 0 on failure.
 */
static int HvLocateMsrTables(const HV_U8* ImageBase, HV_U32 TextRva, HV_U32 TextSize,
                             HV_U32 ImageSize, HV_U32 CallRva, HV_U32 SetPolicyFnRva,
                             HV_U32 SetPolicyFnSize, HV_MSR_TABLES* Out) {
  if (!ImageBase || !Out || !TextSize) return 0;
  if (TextRva > ImageSize || TextSize > ImageSize - TextRva) return 0;
  HV_U32 textEnd = TextRva + TextSize;
  if (SetPolicyFnRva < TextRva || SetPolicyFnRva >= textEnd) return 0;

  HV_U32 scanLen = SetPolicyFnSize ? SetPolicyFnSize : 256U;
  if (scanLen > 512U) scanLen = 512U;
  if (scanLen > textEnd - SetPolicyFnRva) scanLen = textEnd - SetPolicyFnRva;
  if (scanLen < 16U) return 0;

  const HV_U8* fn = ImageBase + SetPolicyFnRva;

  /* 1. Collect disp32 candidates from [base + 8*idx + disp32] loads/cmps. */
  HV_U32 cand[32];
  HV_U32 nCand = 0;
  for (HV_U32 p = 0; p + 7 <= scanLen; p++) {
    HV_U8 rex = 0;
    HV_U32 op = p;
    if (fn[p] >= 0x40U && fn[p] <= 0x4FU) {
      rex = fn[p];
      op = p + 1;
    }
    if (op + 7 > scanLen) continue;
    if (fn[op] != 0x8BU && fn[op] != 0x39U && fn[op] != 0x3BU) continue;
    if (!HvHasScaledSibIndex(rex, fn[op + 1], fn[op + 2], 3)) continue;

    HV_U32 disp = HvReadU32(fn + op + 3);
    if (disp == 0 || disp + 8U > ImageSize) continue;

    int dup = 0;
    for (HV_U32 c = 0; c < nCand; c++) {
      if (cand[c] == disp) { dup = 1; break; }
    }
    if (!dup && nCand < 32U) cand[nCand++] = disp;
  }

  /* Find paired (d1, d1 + 4) forming a strictly monotonic MSR range table. */
  HV_U32 rangeRva = 0;
  HV_U32 entryCount = 0;
  HV_U32 targetIdx[4] = {0, 0, 0, 0};

  for (HV_U32 a = 0; a < nCand && !rangeRva; a++) {
    HV_U32 d1 = cand[a];
    int hasPair = 0;
    for (HV_U32 b = 0; b < nCand; b++) {
      if (cand[b] == d1 + 4U) { hasPair = 1; break; }
    }
    if (!hasPair) continue;

    HV_U32 walkCount = 0;
    HV_U32 prevEnd = 0;
    while (walkCount < 4096U && (HV_U64)d1 + ((HV_U64)walkCount + 1ULL) * 8ULL <= ImageSize) {
      const HV_U8* ent = ImageBase + d1 + (HV_U64)walkCount * 8ULL;
      HV_U32 s = HvReadU32(ent);
      HV_U32 e = HvReadU32(ent + 4);
      if (s > e) break;
      if (walkCount > 0 && s <= prevEnd) break;
      prevEnd = e;
      walkCount++;
    }
    if (walkCount < 3U) continue;

    HV_U32 tmpIdx[4];
    if (!HvCheckAllTargetMsrs(ImageBase, d1, walkCount, tmpIdx)) continue;

    /* Refine EntryCount using `mov r32, hi` (entryCount = hi + 1) if present. */
    HV_U32 refinedCount = walkCount;
    HV_U32 bestHi = 0;
    for (HV_U32 p = 0; p + 5 <= scanLen; p++) {
      HV_U32 op = (fn[p] >= 0x40U && fn[p] <= 0x4FU) ? (p + 1) : p;
      if (op + 5 > scanLen) continue;
      if (fn[op] < 0xB8U || fn[op] > 0xBFU) continue;
      HV_U32 hi = HvReadU32(fn + op + 1);
      if (hi < 2U || hi >= walkCount) continue;
      HV_U32 hiIdx[4];
      if (HvCheckAllTargetMsrs(ImageBase, d1, hi + 1U, hiIdx) && hi + 1U > bestHi) {
        bestHi = hi + 1U;
      }
    }
    if (bestHi > 0) refinedCount = bestHi;

    if (!HvCheckAllTargetMsrs(ImageBase, d1, refinedCount, targetIdx)) continue;
    rangeRva = d1;
    entryCount = refinedCount;
  }

  if (!rangeRva || !entryCount) {
    HV_DBG("RangeTable not found in HvSetMsrPolicy @ 0x%X\n", SetPolicyFnRva);
    return 0;
  }

  /* 2. Locate PolicyTableRva via `mov word ptr [base + 2*idx + disp32], r16`. */
  HV_U32 policyRva = 0;
  for (HV_U32 p = 0; p + 8 <= scanLen; p++) {
    if (fn[p] != 0x66U) continue;
    HV_U8 rex = 0;
    HV_U32 op = p + 1;
    if (op < scanLen && fn[op] >= 0x40U && fn[op] <= 0x4FU) {
      rex = fn[op];
      op++;
    }
    if (op + 7 > scanLen) continue;
    if (fn[op] != 0x89U) continue;
    if (!HvHasScaledSibIndex(rex, fn[op + 1], fn[op + 2], 1)) continue;

    HV_U32 disp = HvReadU32(fn + op + 3);
    if (disp == 0 || disp > ImageSize || entryCount * 2U > ImageSize - disp) continue;

    int valid = 1;
    for (int t = 0; t < 4; t++) {
      HV_U16 pol = HvReadU16(ImageBase + disp + (HV_U64)targetIdx[t] * 2ULL);
      if ((pol & 0x8007U) != 0x8003U) { valid = 0; break; }
    }
    if (valid) {
      policyRva = disp;
      break;
    }
  }

  if (!policyRva) {
    HV_DBG("PolicyTable not found in HvSetMsrPolicy @ 0x%X\n", SetPolicyFnRva);
    return 0;
  }

  /* 3. Locate CpuMaskTableRva (optional). */
  HV_U32 maskRva = 0;

  /* Pass 1: REX.W mov qword ptr [base + 8*idx + disp32], 6 */
  for (HV_U32 p = 0; p + 12 <= scanLen; p++) {
    HV_U8 rex = fn[p];
    if (rex < 0x48U || rex > 0x4FU) continue;
    if (fn[p + 1] != 0xC7U || fn[p + 2] != 0x84U) continue;
    if (!HvHasScaledSibIndex(rex, fn[p + 2], fn[p + 3], 3)) continue;

    HV_U32 disp = HvReadU32(fn + p + 4);
    HV_U32 imm = HvReadU32(fn + p + 8);
    if (imm != 6U) continue;
    if (disp == 0 || disp == rangeRva || disp == rangeRva + 4U) continue;
    if (disp > ImageSize || entryCount * 8U > ImageSize - disp) continue;
    if (HvReadU64(ImageBase + disp + (HV_U64)targetIdx[0] * 8ULL) == 0ULL) continue;

    maskRva = disp;
    break;
  }

  /* Pass 2 fallback: REX.W mov qword ptr [base + 8*idx + disp32], reg64 */
  if (!maskRva) {
    for (HV_U32 p = 0; p + 8 <= scanLen; p++) {
      HV_U8 rex = fn[p];
      if (rex < 0x48U || rex > 0x4FU) continue;
      if (fn[p + 1] != 0x89U) continue;
      if (!HvHasScaledSibIndex(rex, fn[p + 2], fn[p + 3], 3)) continue;

      HV_U32 disp = HvReadU32(fn + p + 4);
      if (disp == 0 || disp == rangeRva || disp == rangeRva + 4U) continue;
      if (disp > ImageSize || entryCount * 8U > ImageSize - disp) continue;
      if ((HvReadU64(ImageBase + disp + (HV_U64)targetIdx[0] * 8ULL) & 0x2ULL) == 0ULL) continue;

      maskRva = disp;
      break;
    }
  }

  Out->CallRva = CallRva;
  Out->SetPolicyFnRva = SetPolicyFnRva;
  Out->RangeTableRva = rangeRva;
  Out->PolicyTableRva = policyRva;
  Out->CpuMaskTableRva = maskRva;
  Out->EntryCount = entryCount;
  return 1;
}

#endif /* HV_MSR_SCAN_H */
