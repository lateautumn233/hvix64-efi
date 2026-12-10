#include "efi_min.h"

typedef struct {
  UINT8 pad0[0x30];
  void* DllBase;
  void* EntryPoint;
  UINT32 SizeOfImage;
} KLDR_MIN;

#define FAKE_IMAGE_SIZE      0x415000U
#define FAKE_E_LFANEW        0x80U
#define FAKE_NT              FAKE_E_LFANEW
#define FAKE_OPT             (FAKE_NT + 4 + 20)
#define FAKE_SEC             (FAKE_OPT + 0xF0)
#define FAKE_RDATA_VA        0x1000U
#define FAKE_RDATA_VSIZE     0x1000U
#define FAKE_RANGE_TBL_RVA   0x1100U
#define FAKE_DATA_VA         0x2000U
#define FAKE_DATA_VSIZE      0x1000U
#define FAKE_MASK_TBL_RVA    0x2000U
#define FAKE_POLICY_TBL_RVA  0x2100U
#define FAKE_TEXT_VA         0x200000U
#define FAKE_TEXT_VSIZE      0x200000U
#define FAKE_CALL_RVA        0x33E512U
#define FAKE_TARGET_RVA      0x300000U

static UINT8 gFakeHvix64[FAKE_IMAGE_SIZE];
static KLDR_MIN gFakeEntry;

static EFI_GUID gFakeTestGuid = {0x4e2a7c91,0x3b55,0x4d08,{0xa1,0x66,0x2f,0x90,0xc4,0x13,0x7e,0x52}};
typedef struct { UINT64 Magic; void* (*RunTest)(void); } FAKE_TEST_PROTOCOL;
static FAKE_TEST_PROTOCOL gFakeTest;

static void W16(UINT8* p, UINT16 v) { p[0] = (UINT8)v; p[1] = (UINT8)(v >> 8); }
static void W32(UINT8* p, UINT32 v) {
  p[0] = (UINT8)v; p[1] = (UINT8)(v >> 8); p[2] = (UINT8)(v >> 16); p[3] = (UINT8)(v >> 24);
}
static void W64(UINT8* p, UINT64 v) {
  W32(p, (UINT32)v);
  W32(p + 4, (UINT32)(v >> 32));
}

static void WriteSectionHeader(UINT8* sec, const char* name, UINT32 vsize, UINT32 va) {
  for (UINTN i = 0; i < 8; i++) sec[i] = 0;
  for (UINTN i = 0; i < 8 && name[i]; i++) sec[i] = (UINT8)name[i];
  W32(sec + 8, vsize);
  W32(sec + 12, va);
}

/* Emit `call rel32` from callRva to targetRva inside the fake image. */
static void EmitCall(UINT8* img, UINT32 callRva, UINT32 targetRva) {
  UINT32 rel = targetRva - (callRva + 5);
  img[callRva] = 0xE8;
  W32(img + callRva + 1, rel);
}

/* Emit a synthetic HvSetMsrPolicy body referencing the static MSR tables. */
static void EmitFakeSetMsrPolicy(UINT8* p, UINT32 fnRva) {
  UINT32 o = fnRva;
  /* mov r10d, 3 (hi = entryCount - 1) */
  p[o++] = 0x41; p[o++] = 0xBA; W32(p + o, 3U); o += 4;
  /* mov ebx, dword ptr [rdi + 8*r11 + FAKE_RANGE_TBL_RVA] */
  p[o++] = 0x42; p[o++] = 0x8B; p[o++] = 0x9C; p[o++] = 0xDF;
  W32(p + o, FAKE_RANGE_TBL_RVA); o += 4;
  /* cmp dword ptr [rdi + 8*r11 + FAKE_RANGE_TBL_RVA + 4], ecx */
  p[o++] = 0x42; p[o++] = 0x39; p[o++] = 0x8C; p[o++] = 0xDF;
  W32(p + o, FAKE_RANGE_TBL_RVA + 4U); o += 4;
  /* mov word ptr [rdi + 2*r11 + FAKE_POLICY_TBL_RVA], r8w */
  p[o++] = 0x66; p[o++] = 0x46; p[o++] = 0x89; p[o++] = 0x84; p[o++] = 0x5F;
  W32(p + o, FAKE_POLICY_TBL_RVA); o += 4;
  /* mov qword ptr [rdi + 8*r11 + FAKE_MASK_TBL_RVA], 6 */
  p[o++] = 0x4A; p[o++] = 0xC7; p[o++] = 0x84; p[o++] = 0xDF;
  W32(p + o, FAKE_MASK_TBL_RVA); o += 4;
  W32(p + o, 6U); o += 4;
  p[o++] = 0xC3;
}

/* Build a minimal PE64 image with static MSR tables and the MSR call group. */
static void BuildFakeHvix64(void) {
  UINT8* p = gFakeHvix64;
  for (UINTN i = 0; i < sizeof(gFakeHvix64); i++) p[i] = 0;

  /* DOS header */
  p[0] = 'M'; p[1] = 'Z';
  W32(p + 0x3C, FAKE_E_LFANEW);

  /* NT headers */
  p[FAKE_NT + 0] = 'P'; p[FAKE_NT + 1] = 'E'; p[FAKE_NT + 2] = 0; p[FAKE_NT + 3] = 0;
  W16(p + FAKE_NT + 4, 0x8664);       /* Machine */
  W16(p + FAKE_NT + 6, 3);            /* NumberOfSections */
  W16(p + FAKE_NT + 20, 0xF0);        /* SizeOfOptionalHeader */

  /* Optional header (PE32+) */
  W16(p + FAKE_OPT + 0, 0x20B);
  W32(p + FAKE_OPT + 56, FAKE_IMAGE_SIZE);   /* SizeOfImage */
  W32(p + FAKE_OPT + 60, 0x1000);            /* SizeOfHeaders */
  W32(p + FAKE_OPT + 32, 0x1000);            /* SectionAlignment */
  W32(p + FAKE_OPT + 36, 0x200);             /* FileAlignment */

  /* Section headers: .rdata, .data, .text */
  WriteSectionHeader(p + FAKE_SEC + 0 * 40, ".rdata", FAKE_RDATA_VSIZE, FAKE_RDATA_VA);
  WriteSectionHeader(p + FAKE_SEC + 1 * 40, ".data",  FAKE_DATA_VSIZE,  FAKE_DATA_VA);
  WriteSectionHeader(p + FAKE_SEC + 2 * 40, ".text",  FAKE_TEXT_VSIZE,  FAKE_TEXT_VA);

  /* Static MSR RangeTable, PolicyTable, and CpuMaskTable */
  static const UINT32 starts[4] = {0x0000U, 0x0150U, 0x01AEU, 0x0650U};
  static const UINT32 ends[4]   = {0x0000U, 0x0150U, 0x01AEU, 0x0651U};
  static const UINT16 pols[4]   = {0x800BU, 0x800BU, 0x800BU, 0x848BU};
  static const UINT64 masks[4]  = {0x6ULL,  0x6ULL,  0x2ULL,  0x2ULL};
  for (UINTN i = 0; i < 4; i++) {
    W32(p + FAKE_RANGE_TBL_RVA + i * 8, starts[i]);
    W32(p + FAKE_RANGE_TBL_RVA + i * 8 + 4, ends[i]);
    W16(p + FAKE_POLICY_TBL_RVA + i * 2, pols[i]);
    W64(p + FAKE_MASK_TBL_RVA + i * 8, masks[i]);
  }

  EmitFakeSetMsrPolicy(p, FAKE_TARGET_RVA);

  /* MSR policy call group: 0x150 / 0x1ae / 0x650 / 0x651, all to one target. */
  UINT32 movEcx = FAKE_CALL_RVA - 5;
  UINT32 movEdx = movEcx - 5;
  p[movEdx] = 0xBA; W32(p + movEdx + 1, 0x801B);    /* mov edx, 0x801b */
  const UINT8 mov150[5] = {0xB9, 0x50, 0x01, 0x00, 0x00};
  for (UINTN i = 0; i < 5; i++) p[movEcx + i] = mov150[i]; /* mov ecx, 0x150 */
  EmitCall(p, FAKE_CALL_RVA, FAKE_TARGET_RVA);

  UINT32 off = FAKE_CALL_RVA + 5;
  const UINT32 msrs[3] = {0x1AE, 0x650, 0x651};
  for (UINTN m = 0; m < 3; m++) {
    p[off] = 0xBA; W32(p + off + 1, 0x801B); off += 5;
    p[off] = 0xB9; W32(p + off + 1, msrs[m]); off += 5;
    EmitCall(p, off, FAKE_TARGET_RVA); off += 5;
  }
}

__declspec(dllexport) __attribute__((noinline))
EFI_STATUS EFIAPI BlLdrLoadImage(UINT32 a1, void* a2, UINT32 a3, UINT32 a4, UINT64 a5, UINT64 a6, UINT64 a7, UINT64 a8, void** OutEntry) {
  (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
  *OutEntry = &gFakeEntry;
  return EFI_SUCCESS;
}

__attribute__((noinline)) void* RunTest(void) {
  BuildFakeHvix64();
  gFakeEntry.DllBase = gFakeHvix64;
  gFakeEntry.SizeOfImage = FAKE_IMAGE_SIZE;
  void* out = NULL;
  BlLdrLoadImage(0, NULL, 0, 0, 0, 0, 0, 0, &out);
  return out;
}

EFI_STATUS EFIAPI DriverEntry(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  gFakeTest.Magic = 0x46414B4530313031ULL;
  gFakeTest.RunTest = RunTest;
  SystemTable->BootServices->InstallMultipleProtocolInterfaces(&ImageHandle, &gFakeTestGuid, &gFakeTest, NULL);
  return EFI_SUCCESS;
}
