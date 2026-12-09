#include "efi_min.h"

#define BY_PROTOCOL 2
#define EFI_OPEN_PROTOCOL_GET_PROTOCOL 0x02
#define EFI_FILE_MODE_READ 1ULL

static EFI_SYSTEM_TABLE *gST = NULL;
static EFI_BOOT_SERVICES *gBS = NULL;

static EFI_GUID gEfiSimpleFileSystemProtocolGuid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiFileInfoGuid = {0x09576e92,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiLoadedImageProtocolGuid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gHvTestProtocolGuid = {0x9b2c4d6e,0x8f10,0x4a21,{0xb3,0x77,0x5c,0x02,0xe1,0x9a,0x46,0xd8}};
static EFI_GUID gFakeTestGuid = {0x4e2a7c91,0x3b55,0x4d08,{0xa1,0x66,0x2f,0x90,0xc4,0x13,0x7e,0x52}};

typedef struct { UINT64 Magic; EFI_STATUS (*PatchWinload)(void*); } HV_TEST_PROTOCOL;
typedef struct { UINT64 Magic; void* (*RunTest)(void); } FAKE_TEST_PROTOCOL;

static void* memcpy(void* dst, const void* src, UINTN n) { UINT8* d=(UINT8*)dst; const UINT8* s=(const UINT8*)src; while(n--) *d++=*s++; return dst; }
static void* memset(void* dst, int c, UINTN n) { UINT8* d=(UINT8*)dst; while(n--) *d++=(UINT8)c; return dst; }
static UINTN StrLen(const CHAR16* s){ UINTN n=0; while(s[n]) n++; return n; }
static void Print(const CHAR16* s){ if(gST&&gST->ConOut&&s) gST->ConOut->OutputString(gST->ConOut,(CHAR16*)s); }

static EFI_STATUS FindFile(CHAR16* Path, EFI_FILE_PROTOCOL** OutFile) {
  *OutFile = NULL;
  EFI_HANDLE* Handles = NULL; UINTN Count = 0;
  EFI_STATUS st = gBS->LocateHandleBuffer(BY_PROTOCOL, &gEfiSimpleFileSystemProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR(st)) return st;
  for (UINTN i = 0; i < Count; i++) {
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* Fs = NULL;
    st = gBS->OpenProtocol(Handles[i], &gEfiSimpleFileSystemProtocolGuid, (void**)&Fs, NULL, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
    if (EFI_ERROR(st) || !Fs) continue;
    EFI_FILE_PROTOCOL* Root = NULL;
    st = Fs->OpenVolume(Fs, &Root);
    if (EFI_ERROR(st) || !Root) continue;
    EFI_FILE_PROTOCOL* File = NULL;
    st = Root->Open(Root, &File, Path, EFI_FILE_MODE_READ, 0);
    Root->Close(Root);
    if (!EFI_ERROR(st) && File) { *OutFile = File; gBS->FreePool(Handles); return EFI_SUCCESS; }
  }
  gBS->FreePool(Handles);
  return EFI_NOT_FOUND;
}

static EFI_STATUS ReadWholeFile(EFI_FILE_PROTOCOL* File, void** OutBuffer, UINTN* OutSize) {
  UINT64 InfoBuf[128]; UINTN InfoSize = sizeof(InfoBuf);
  EFI_STATUS st = File->GetInfo(File, &gEfiFileInfoGuid, &InfoSize, InfoBuf);
  if (EFI_ERROR(st)) return st;
  EFI_FILE_INFO* info = (EFI_FILE_INFO*)InfoBuf;
  UINTN Size = (UINTN)info->FileSize;
  void* Buffer = NULL;
  st = gBS->AllocatePool(2, Size ? Size : 1, &Buffer);
  if (EFI_ERROR(st)) return st;
  UINTN ReadSize = Size;
  st = File->Read(File, &ReadSize, Buffer);
  if (EFI_ERROR(st)) { gBS->FreePool(Buffer); return st; }
  *OutBuffer = Buffer; *OutSize = ReadSize; return EFI_SUCCESS;
}

static EFI_STATUS LoadImageFromFile(EFI_HANDLE Parent, CHAR16* Path, EFI_HANDLE* OutHandle, EFI_LOADED_IMAGE_PROTOCOL** OutLi) {
  EFI_FILE_PROTOCOL* File = NULL;
  EFI_STATUS st = FindFile(Path, &File);
  if (EFI_ERROR(st)) return st;
  void* Buffer = NULL; UINTN Size = 0;
  st = ReadWholeFile(File, &Buffer, &Size);
  File->Close(File);
  if (EFI_ERROR(st)) return st;
  st = gBS->LoadImage(FALSE, Parent, NULL, Buffer, Size, OutHandle);
  gBS->FreePool(Buffer);
  if (EFI_ERROR(st)) return st;
  if (OutLi) {
    st = gBS->OpenProtocol(*OutHandle, &gEfiLoadedImageProtocolGuid, (void**)OutLi, Parent, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
  }
  return st;
}

EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  gST = SystemTable; gBS = SystemTable->BootServices;
  Print(L"[hvtest] loading test driver\r\n");
  EFI_HANDLE DrvHandle = NULL; EFI_LOADED_IMAGE_PROTOCOL* DrvLi = NULL;
  EFI_STATUS st = LoadImageFromFile(ImageHandle, L"\\EFI\\Boot\\hvix64patch_test.efi", &DrvHandle, &DrvLi);
  if (EFI_ERROR(st)) { Print(L"[hvtest] driver load failed\r\n"); return st; }
  UINTN ExitSize = 0; CHAR16* ExitData = NULL;
  st = gBS->StartImage(DrvHandle, &ExitSize, &ExitData);
  if (EFI_ERROR(st)) { Print(L"[hvtest] driver start failed\r\n"); return st; }

  Print(L"[hvtest] loading fake winload\r\n");
  EFI_HANDLE WinHandle = NULL; EFI_LOADED_IMAGE_PROTOCOL* WinLi = NULL;
  st = LoadImageFromFile(ImageHandle, L"\\fakewinload.efi", &WinHandle, &WinLi);
  if (EFI_ERROR(st)) { Print(L"[hvtest] fake winload load failed\r\n"); return st; }
  Print(L"[hvtest] patching fake winload export\r\n");
  HV_TEST_PROTOCOL* Test = NULL;
  st = gBS->LocateProtocol(&gHvTestProtocolGuid, NULL, (void**)&Test);
  if (EFI_ERROR(st) || !Test) { Print(L"[hvtest] test protocol missing\r\n"); return st; }
  st = Test->PatchWinload(WinLi->ImageBase);
  if (EFI_ERROR(st)) { Print(L"[hvtest] PatchWinload failed\r\n"); return st; }

  st = gBS->StartImage(WinHandle, &ExitSize, &ExitData);
  if (EFI_ERROR(st)) { Print(L"[hvtest] fake winload start failed\r\n"); return st; }
  FAKE_TEST_PROTOCOL* Fake = NULL;
  st = gBS->LocateProtocol(&gFakeTestGuid, NULL, (void**)&Fake);
  if (EFI_ERROR(st) || !Fake) { Print(L"[hvtest] fake protocol missing\r\n"); return st; }
  void* Entry = Fake->RunTest();
  if (!Entry) { Print(L"[hvtest] RunTest returned null\r\n"); return EFI_DEVICE_ERROR; }
  UINT8* Base = *(UINT8**)((UINT8*)Entry + 0x30);
  UINT32 SizeOfImage = *(UINT32*)((UINT8*)Entry + 0x40);
  Print(L"[hvtest] checking patched fake hvix64\r\n");
  if (SizeOfImage != 0x415000) { Print(L"[hvtest] bad size\r\n"); return EFI_DEVICE_ERROR; }
  BOOLEAN ok = (Base[0x33E512] == 0xE8);
  const UINT16* pols = (const UINT16*)(Base + 0x2100);
  const UINT64* masks = (const UINT64*)(Base + 0x2000);
  if (pols[0] != 0x800B) ok = FALSE;
  for (UINTN i = 1; i < 4; i++) {
    if (pols[i] != 0x801B || masks[i] != 0x6ULL) ok = FALSE;
  }
  Print(ok ? L"[hvtest] PASS: BlLdrLoadImage hook patched hvix64\r\n" : L"[hvtest] FAIL: patch missing\r\n");
  return ok ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}
