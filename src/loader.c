#include "efi_min.h"

#define BY_PROTOCOL 2
#define EFI_OPEN_PROTOCOL_GET_PROTOCOL 0x02
#define EFI_FILE_MODE_READ 0x0000000000000001ULL

static EFI_SYSTEM_TABLE *gST = NULL;
static EFI_BOOT_SERVICES *gBS = NULL;

static EFI_GUID gEfiSimpleFileSystemProtocolGuid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiFileInfoGuid = {0x09576e92,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiDevicePathProtocolGuid = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};

static void* memcpy(void* dst, const void* src, UINTN n) {
  UINT8* d = (UINT8*)dst; const UINT8* s = (const UINT8*)src;
  while (n--) *d++ = *s++;
  return dst;
}
static void* memset(void* dst, int c, UINTN n) {
  UINT8* d = (UINT8*)dst;
  while (n--) *d++ = (UINT8)c;
  return dst;
}
static UINTN StrLen(const CHAR16* s) { UINTN n = 0; while (s[n]) n++; return n; }

static void Print(const CHAR16* s) {
  if (gST && gST->ConOut && s) gST->ConOut->OutputString(gST->ConOut, (CHAR16*)s);
}

static EFI_STATUS FindFile(CHAR16* Path, EFI_FILE_PROTOCOL** OutFile, EFI_HANDLE* OutVolumeHandle) {
  *OutFile = NULL; if (OutVolumeHandle) *OutVolumeHandle = NULL;
  EFI_HANDLE* Handles = NULL;
  UINTN Count = 0;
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
    if (!EFI_ERROR(st) && File) {
      *OutFile = File;
      if (OutVolumeHandle) *OutVolumeHandle = Handles[i];
      gBS->FreePool(Handles);
      return EFI_SUCCESS;
    }
  }
  gBS->FreePool(Handles);
  return EFI_NOT_FOUND;
}

static EFI_STATUS ReadWholeFile(EFI_FILE_PROTOCOL* File, void** OutBuffer, UINTN* OutSize) {
  UINT64 InfoBuf[128];
  UINTN InfoSize = sizeof(InfoBuf);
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
  *OutBuffer = Buffer;
  *OutSize = ReadSize;
  return EFI_SUCCESS;
}

static EFI_STATUS LoadAndStartDriver(EFI_HANDLE ImageHandle, CHAR16* Path) {
  EFI_FILE_PROTOCOL* File = NULL;
  EFI_STATUS st = FindFile(Path, &File, NULL);
  if (EFI_ERROR(st)) {
    Print(L"[hvix64loader] driver not found: ");
    Print(Path);
    Print(L"\r\n");
    return st;
  }
  void* Buffer = NULL; UINTN Size = 0;
  st = ReadWholeFile(File, &Buffer, &Size);
  File->Close(File);
  if (EFI_ERROR(st)) return st;
  EFI_HANDLE DriverHandle = NULL;
  st = gBS->LoadImage(FALSE, ImageHandle, NULL, Buffer, Size, &DriverHandle);
  gBS->FreePool(Buffer);
  if (EFI_ERROR(st)) {
    Print(L"[hvix64loader] LoadImage(driver) failed\r\n");
    return st;
  }
  UINTN ExitDataSize = 0; CHAR16* ExitData = NULL;
  st = gBS->StartImage(DriverHandle, &ExitDataSize, &ExitData);
  if (EFI_ERROR(st)) Print(L"[hvix64loader] StartImage(driver) failed\r\n");
  else Print(L"[hvix64loader] driver started\r\n");
  return st;
}

static UINTN DevicePathSize(EFI_DEVICE_PATH_PROTOCOL* Dp) {
  UINTN total = 0;
  if (!Dp) return 0;
  while (1) {
    UINTN len = Dp->Length[0] | ((UINTN)Dp->Length[1] << 8);
    if (len < 4) return 0;
    total += len;
    if (Dp->Type == 0x7F && Dp->SubType == 0xFF) break;
    Dp = (EFI_DEVICE_PATH_PROTOCOL*)((UINT8*)Dp + len);
  }
  return total;
}

static EFI_DEVICE_PATH_PROTOCOL* MakeFilePath(EFI_HANDLE VolumeHandle, CHAR16* Path) {
  EFI_DEVICE_PATH_PROTOCOL* Base = NULL;
  EFI_STATUS st = gBS->HandleProtocol(VolumeHandle, &gEfiDevicePathProtocolGuid, (void**)&Base);
  if (EFI_ERROR(st) || !Base) return NULL;
  UINTN BaseSize = DevicePathSize(Base);
  // Exclude the base end node so the file path node is inserted before it.
  UINTN CopySize = BaseSize;
  {
    UINT8* q = (UINT8*)Base;
    UINTN off = 0;
    while (off + 4 <= BaseSize) {
      EFI_DEVICE_PATH_PROTOCOL* n = (EFI_DEVICE_PATH_PROTOCOL*)(q + off);
      UINTN len = n->Length[0] | ((UINTN)n->Length[1] << 8);
      if (len < 4) break;
      if (n->Type == 0x7F && n->SubType == 0xFF) { CopySize = off; break; }
      off += len;
    }
  }
  UINTN PathChars = StrLen(Path);
  UINTN NodeSize = 4 + (PathChars + 1) * 2;
  UINTN Total = CopySize + NodeSize + 4;
  void* Buffer = NULL;
  st = gBS->AllocatePool(2, Total, &Buffer);
  if (EFI_ERROR(st)) return NULL;
  UINT8* p = (UINT8*)Buffer;
  memcpy(p, Base, CopySize);
  p += CopySize;
  EFI_DEVICE_PATH_PROTOCOL* Node = (EFI_DEVICE_PATH_PROTOCOL*)p;
  Node->Type = 0x04; Node->SubType = 0x04;
  Node->Length[0] = (UINT8)(NodeSize & 0xFF);
  Node->Length[1] = (UINT8)((NodeSize >> 8) & 0xFF);
  memcpy(p + 4, Path, (PathChars + 1) * 2);
  p += NodeSize;
  EFI_DEVICE_PATH_PROTOCOL* End = (EFI_DEVICE_PATH_PROTOCOL*)p;
  End->Type = 0x7F; End->SubType = 0xFF; End->Length[0] = 4; End->Length[1] = 0;
  return (EFI_DEVICE_PATH_PROTOCOL*)Buffer;
}

static EFI_STATUS BootWindows(EFI_HANDLE ImageHandle) {
  static CHAR16* Paths[] = {
    L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
    L"\\EFI\\Boot\\bootmgfw.efi",
    L"\\EFI\\Microsoft\\Boot\\BOOTMGFW.EFI"
  };
  EFI_FILE_PROTOCOL* File = NULL;
  EFI_HANDLE VolumeHandle = NULL;
  CHAR16* FoundPath = NULL;
  EFI_STATUS st = EFI_NOT_FOUND;
  for (UINTN i = 0; i < sizeof(Paths)/sizeof(Paths[0]); i++) {
    st = FindFile(Paths[i], &File, &VolumeHandle);
    if (!EFI_ERROR(st)) { FoundPath = Paths[i]; break; }
  }
  if (EFI_ERROR(st)) { Print(L"[hvix64loader] bootmgfw.efi not found\r\n"); return st; }
  File->Close(File);

  EFI_DEVICE_PATH_PROTOCOL* Dp = MakeFilePath(VolumeHandle, FoundPath);
  EFI_HANDLE BootHandle = NULL;
  if (Dp) {
    st = gBS->LoadImage(TRUE, ImageHandle, Dp, NULL, 0, &BootHandle);
    gBS->FreePool(Dp);
  }
  if (EFI_ERROR(st) || !BootHandle) {
    // Fallback: load from a memory buffer
    st = FindFile(FoundPath, &File, NULL);
    if (EFI_ERROR(st)) return st;
    void* Buffer = NULL; UINTN Size = 0;
    st = ReadWholeFile(File, &Buffer, &Size);
    File->Close(File);
    if (EFI_ERROR(st)) return st;
    st = gBS->LoadImage(TRUE, ImageHandle, NULL, Buffer, Size, &BootHandle);
    gBS->FreePool(Buffer);
  }
  if (EFI_ERROR(st) || !BootHandle) { Print(L"[hvix64loader] LoadImage(bootmgfw) failed\r\n"); return st; }

  Print(L"[hvix64loader] starting Windows...\r\n");
  UINTN ExitDataSize = 0; CHAR16* ExitData = NULL;
  st = gBS->StartImage(BootHandle, &ExitDataSize, &ExitData);
  return st;
}

#ifdef TEST_MODE
EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  gST = SystemTable; gBS = SystemTable->BootServices;
  Print(L"[hvix64test] loading driver\r\n");
  EFI_STATUS st = LoadAndStartDriver(ImageHandle, L"\\EFI\\Boot\\hvix64patch.efi");
  if (EFI_ERROR(st)) return st;
  EFI_FILE_PROTOCOL* File = NULL;
  st = FindFile(L"\\hvix64.exe", &File, NULL);
  if (EFI_ERROR(st)) { Print(L"[hvix64test] hvix64.exe not found\r\n"); return st; }
  void* Buffer = NULL; UINTN Size = 0;
  st = ReadWholeFile(File, &Buffer, &Size);
  File->Close(File);
  if (EFI_ERROR(st)) { Print(L"[hvix64test] read failed\r\n"); return st; }
  UINT8* b = (UINT8*)Buffer;
  BOOLEAN ok = TRUE;
  for (UINTN i = 0; i < 5; i++) if (b[0x169512 + i] != 0x90) ok = FALSE;
  Print(ok ? L"[hvix64test] PASS: patch bytes present\r\n" : L"[hvix64test] FAIL: patch bytes missing\r\n");
  gBS->FreePool(Buffer);
  return ok ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}
#else
EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  gST = SystemTable; gBS = SystemTable->BootServices;
  Print(L"[hvix64loader] loading hvix64patch.efi\r\n");
  EFI_STATUS st = LoadAndStartDriver(ImageHandle, L"\\EFI\\Boot\\hvix64patch.efi");
  if (EFI_ERROR(st)) {
    Print(L"[hvix64loader] cannot load driver; aborting\r\n");
    return st;
  }
  return BootWindows(ImageHandle);
}
#endif
