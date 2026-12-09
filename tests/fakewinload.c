#include "efi_min.h"

typedef struct {
  UINT8 pad0[0x30];
  void* DllBase;
  void* EntryPoint;
  UINT32 SizeOfImage;
} KLDR_MIN;

#define FAKE_IMAGE_SIZE   0x415000U
#define FAKE_E_LFANEW     0x80U
#define FAKE_NT           FAKE_E_LFANEW
#define FAKE_OPT          (FAKE_NT + 4 + 20)
#define FAKE_SEC          (FAKE_OPT + 0xF0)
#define FAKE_TEXT_VA      0x200000U
#define FAKE_TEXT_VSIZE   0x200000U
#define FAKE_CALL_RVA     0x33E512U
#define FAKE_TARGET_RVA   0x300000U

static UINT8 gFakeHvix64[FAKE_IMAGE_SIZE];
static KLDR_MIN gFakeEntry;

static EFI_GUID gFakeTestGuid = {0x4e2a7c91,0x3b55,0x4d08,{0xa1,0x66,0x2f,0x90,0xc4,0x13,0x7e,0x52}};
typedef struct { UINT64 Magic; void* (*RunTest)(void); } FAKE_TEST_PROTOCOL;
static FAKE_TEST_PROTOCOL gFakeTest;

static void W16(UINT8* p, UINT16 v) { p[0] = (UINT8)v; p[1] = (UINT8)(v >> 8); }
static void W32(UINT8* p, UINT32 v) {
  p[0] = (UINT8)v; p[1] = (UINT8)(v >> 8); p[2] = (UINT8)(v >> 16); p[3] = (UINT8)(v >> 24);
}

/* Emit `call rel32` from callRva to targetRva inside the fake image. */
static void EmitCall(UINT8* img, UINT32 callRva, UINT32 targetRva) {
  UINT32 rel = targetRva - (callRva + 5);
  img[callRva] = 0xE8;
  W32(img + callRva + 1, rel);
}

/* Build a minimal PE64 image whose .text contains the hvix64 MSR call group. */
static void BuildFakeHvix64(void) {
  UINT8* p = gFakeHvix64;
  for (UINTN i = 0; i < sizeof(gFakeHvix64); i++) p[i] = 0;

  /* DOS header */
  p[0] = 'M'; p[1] = 'Z';
  W32(p + 0x3C, FAKE_E_LFANEW);

  /* NT headers */
  p[FAKE_NT + 0] = 'P'; p[FAKE_NT + 1] = 'E'; p[FAKE_NT + 2] = 0; p[FAKE_NT + 3] = 0;
  W16(p + FAKE_NT + 4, 0x8664);       /* Machine */
  W16(p + FAKE_NT + 6, 1);            /* NumberOfSections */
  W16(p + FAKE_NT + 16, 0xF0);        /* SizeOfOptionalHeader */

  /* Optional header (PE32+) */
  W16(p + FAKE_OPT + 0, 0x20B);
  W32(p + FAKE_OPT + 56, FAKE_IMAGE_SIZE);   /* SizeOfImage */
  W32(p + FAKE_OPT + 60, 0x1000);             /* SizeOfHeaders */
  W32(p + FAKE_OPT + 32, 0x1000);             /* SectionAlignment */
  W32(p + FAKE_OPT + 36, 0x200);              /* FileAlignment */

  /* .text section header */
  UINT8* sec = p + FAKE_SEC;
  const char name[8] = {'.','t','e','x','t',0,0,0};
  for (UINTN i = 0; i < 8; i++) sec[i] = (UINT8)name[i];
  W32(sec + 8, FAKE_TEXT_VSIZE);       /* VirtualSize */
  W32(sec + 12, FAKE_TEXT_VA);         /* VirtualAddress */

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
