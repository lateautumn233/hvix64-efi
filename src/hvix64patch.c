#include "efi_min.h"
#include "msr_scan.h"

#define BY_PROTOCOL 2
#define EFI_OPEN_PROTOCOL_GET_PROTOCOL 0x02

// The MSR 0x150/0x1ae/0x650/0x651 policy entries are located at runtime via the
// HvSetMsrPolicy call group (see msr_scan.h) and patched directly in .data;
// no build-specific RVA or image size is required.

static EFI_SYSTEM_TABLE *gST = NULL;
static EFI_BOOT_SERVICES *gBS = NULL;
static EFI_HANDLE gImageHandle = NULL;

static EFI_GUID gEfiLoadedImageProtocolGuid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiSimpleFileSystemProtocolGuid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gHvPatchProtocolGuid = {0x7a3f6b2c,0x1d4e,0x4a7b,{0x9c,0x11,0x2e,0x88,0x6a,0x44,0x91,0x37}};
static UINT8 gHvPatchProtocol = 0;

#ifdef HV_TEST
static EFI_STATUS PatchWinload(void* ImageBase);
static EFI_GUID gHvTestProtocolGuid = {0x9b2c4d6e,0x8f10,0x4a21,{0xb3,0x77,0x5c,0x02,0xe1,0x9a,0x46,0xd8}};
typedef struct {
  UINT64 Magic;
  EFI_STATUS (*PatchWinload)(void*);
} HV_TEST_PROTOCOL;
static HV_TEST_PROTOCOL gHvTestProtocol;
static EFI_STATUS TestPatchWinload(void* ImageBase) { return PatchWinload(ImageBase); }
#endif

static EFI_LOAD_IMAGE gOriginalLoadImage = NULL;
static EFI_GET_MEMORY_MAP gOriginalGetMemoryMap = NULL;
typedef EFI_STATUS (EFIAPI *EFI_EXIT_BOOT_SERVICES)(EFI_HANDLE ImageHandle, UINTN MapKey);
static EFI_EXIT_BOOT_SERVICES gOriginalExitBootServices = NULL;
static BOOLEAN gLoadImageHooked = FALSE;
static BOOLEAN gGetMemoryMapHooked = FALSE;
static BOOLEAN gExitBootServicesHooked = FALSE;

// 12-byte inline hook: mov rax, imm64; jmp rax
static const UINT8 gHookTemplate[12] = {
  0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0
};

static void* memcpy(void* dst, const void* src, UINTN n) {
  UINT8* d = (UINT8*)dst; const UINT8* s = (const UINT8*)src;
  while (n--) *d++ = *s++;
  return dst;
}
static int memcmp(const void* a, const void* b, UINTN n) {
  const UINT8* x = (const UINT8*)a; const UINT8* y = (const UINT8*)b;
  while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
  return 0;
}
static UINTN StrLen(const CHAR16* s) { UINTN n = 0; while (s[n]) n++; return n; }
static CHAR16 ToLower(CHAR16 c) { return (c >= L'A' && c <= L'Z') ? (CHAR16)(c + 32) : c; }
static BOOLEAN StrEndsWith(const CHAR16* s, const CHAR16* suffix) {
  UINTN sl = StrLen(s), xl = StrLen(suffix);
  if (xl > sl) return FALSE;
  for (UINTN i = 0; i < xl; i++) if (ToLower(s[sl - xl + i]) != ToLower(suffix[i])) return FALSE;
  return TRUE;
}

static void Print(const CHAR16* s) {
  if (gST && gST->ConOut && s) gST->ConOut->OutputString(gST->ConOut, (CHAR16*)s);
}

//
// Persistent log on the ESP (same volume as \EFI\Boot\hvix64patch.efi).
// The log is truncated on the first write of each boot, then appended to.
// Logging must never be able to stop the boot: every failure is ignored.
//
#define EFI_FILE_MODE_READ   0x0000000000000001ULL
#define EFI_FILE_MODE_WRITE  0x0000000000000002ULL
#define EFI_FILE_MODE_CREATE 0x8000000000000000ULL
#define EFI_FILE_EOF         0xFFFFFFFFFFFFFFFFULL

static EFI_HANDLE gLogVolumeHandle = NULL;
static BOOLEAN gLogVolumeSearched = FALSE;
static BOOLEAN gLogFirst = TRUE;
static UINT64 gDriverBase = 0;

static BOOLEAN VolumeHasFile(EFI_FILE_PROTOCOL* Root, CHAR16* Path) {
  EFI_FILE_PROTOCOL* f = NULL;
  EFI_STATUS st = Root->Open(Root, &f, Path, EFI_FILE_MODE_READ, 0);
  if (!EFI_ERROR(st) && f) { f->Close(f); return TRUE; }
  return FALSE;
}

static EFI_HANDLE FindLogVolume(void) {
  if (gLogVolumeSearched) return gLogVolumeHandle;
  gLogVolumeSearched = TRUE;
  EFI_HANDLE* handles = NULL;
  UINTN count = 0;
  EFI_STATUS st = gBS->LocateHandleBuffer(BY_PROTOCOL, &gEfiSimpleFileSystemProtocolGuid, NULL, &count, &handles);
  if (EFI_ERROR(st) || !handles) return NULL;

  // Prefer the Windows ESP: it has both the driver file and \EFI\Microsoft\Boot\BCD.
  // Fall back to any volume that carries the driver (e.g. a USB stick).
  for (UINTN pass = 0; pass < 2; pass++) {
    for (UINTN i = 0; i < count; i++) {
      EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* fs = NULL;
      st = gBS->OpenProtocol(handles[i], &gEfiSimpleFileSystemProtocolGuid, (void**)&fs, gImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
      if (EFI_ERROR(st) || !fs) continue;
      EFI_FILE_PROTOCOL* root = NULL;
      st = fs->OpenVolume(fs, &root);
      if (EFI_ERROR(st) || !root) continue;
      BOOLEAN match = VolumeHasFile(root, L"\\EFI\\Boot\\hvix64patch.efi") &&
                      (pass != 0 || VolumeHasFile(root, L"\\EFI\\Microsoft\\Boot\\BCD"));
      root->Close(root);
      if (match) {
        gLogVolumeHandle = handles[i];
        gBS->FreePool(handles);
        return gLogVolumeHandle;
      }
    }
  }
  gBS->FreePool(handles);
  return NULL;
}

static void LogWrite(const char* buf, UINTN len) {
  EFI_HANDLE vol = FindLogVolume();
  if (!vol) return;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* fs = NULL;
  EFI_STATUS st = gBS->OpenProtocol(vol, &gEfiSimpleFileSystemProtocolGuid, (void**)&fs, gImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
  if (EFI_ERROR(st) || !fs) return;
  EFI_FILE_PROTOCOL* root = NULL;
  st = fs->OpenVolume(fs, &root);
  if (EFI_ERROR(st) || !root) return;

  EFI_FILE_PROTOCOL* f = NULL;
  if (gLogFirst) {
    EFI_FILE_PROTOCOL* old = NULL;
    st = root->Open(root, &old, L"\\hvix64patch.log", EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (!EFI_ERROR(st) && old) {
      if (EFI_ERROR(old->Delete(old))) old->Close(old);
    }
    st = root->Open(root, &f, L"\\hvix64patch.log",
                    EFI_FILE_MODE_CREATE | EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (EFI_ERROR(st) || !f) { root->Close(root); return; }
    gLogFirst = FALSE;
  } else {
    st = root->Open(root, &f, L"\\hvix64patch.log", EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (EFI_ERROR(st) || !f) { root->Close(root); return; }
    f->SetPosition(f, EFI_FILE_EOF);
  }
  UINTN size = len;
  f->Write(f, &size, (void*)buf);
  f->Flush(f);
  f->Close(f);
  root->Close(root);
}

static void LogStr(const char* s) {
  char buf[320];
  UINTN n = 0;
  while (s[n] && n < sizeof(buf) - 3) { buf[n] = s[n]; n++; }
  buf[n++] = '\r'; buf[n++] = '\n';
  LogWrite(buf, n);
}

static void LogHex(const char* label, UINT64 v) {
  char buf[320];
  UINTN n = 0;
  while (*label && n < sizeof(buf) - 20) buf[n++] = *label++;
  buf[n++] = '0'; buf[n++] = 'x';
  for (INT32 i = 15; i >= 0; i--) {
    UINTN nib = (UINTN)((v >> (i * 4)) & 0xF);
    buf[n++] = (char)(nib < 10 ? ('0' + nib) : ('A' + nib - 10));
  }
  buf[n++] = '\r'; buf[n++] = '\n';
  LogWrite(buf, n);
}

static UINTN AppendLogText(char* buf, UINTN n, UINTN capacity, const char* text) {
  while (*text && n < capacity) buf[n++] = *text++;
  return n;
}

static UINTN AppendLogHex(char* buf, UINTN n, UINTN capacity, UINT64 value) {
  if (capacity - n < 18) return n;
  buf[n++] = '0'; buf[n++] = 'x';
  for (INT32 i = 15; i >= 0; i--) {
    UINTN nib = (UINTN)((value >> (i * 4)) & 0xF);
    buf[n++] = (char)(nib < 10 ? ('0' + nib) : ('A' + nib - 10));
  }
  return n;
}

//
// Deferred log buffer for callbacks invoked inside winload.efi Application
// Context (custom CR3/GDT), where calling UEFI Boot Services (gBS/gST/Fat.efi)
// causes a page fault. Buffered entries are mirrored to COM1 only when a real
// 16550A UART was probed at DriverEntry, and flushed to \hvix64patch.log in
// GetMemoryMap (Firmware Context, before MapKey generation).
//
static char gDeferredLog[4096];
static UINTN gDeferredLogLen = 0;
static BOOLEAN gDeferredFlushed = FALSE;
static BOOLEAN gSerialPresent = FALSE;

static UINT8 InByte(UINT16 port) {
  UINT8 v;
  __asm__ __volatile__("inb %1, %0" : "=a"(v) : "Nd"(port));
  return v;
}
static void OutByte(UINT16 port, UINT8 v) {
  __asm__ __volatile__("outb %0, %1" :: "a"(v), "Nd"(port));
}
static BOOLEAN ProbeSerial(void) {
  UINT8 lsr = InByte(0x3FD);
  if (lsr == 0xFF || lsr == 0x00) return FALSE;
  UINT8 orig = InByte(0x3FF);
  OutByte(0x3FF, 0x5A);
  if (InByte(0x3FF) != 0x5A) { OutByte(0x3FF, orig); return FALSE; }
  OutByte(0x3FF, 0xA5);
  if (InByte(0x3FF) != 0xA5) { OutByte(0x3FF, orig); return FALSE; }
  OutByte(0x3FF, orig);
  for (UINTN spin = 0; spin < 200; spin++) {
    if (InByte(0x3FD) & 0x20) return TRUE;
  }
  return FALSE;
}
static void SerialWriteBuf(const char* buf, UINTN len) {
  if (!gSerialPresent) return;
  for (UINTN i = 0; i < len; i++) {
    BOOLEAN ready = FALSE;
    for (UINTN spin = 0; spin < 2000; spin++) {
      UINT8 lsr = InByte(0x3FD);
      if (lsr == 0xFF) { gSerialPresent = FALSE; return; }
      if (lsr & 0x20) { ready = TRUE; break; }
    }
    if (!ready) { gSerialPresent = FALSE; return; }
    OutByte(0x3F8, (UINT8)buf[i]);
  }
}

static void DeferredWrite(const char* buf, UINTN len) {
  SerialWriteBuf(buf, len);
  if (gDeferredLogLen < sizeof(gDeferredLog)) {
    UINTN avail = sizeof(gDeferredLog) - gDeferredLogLen;
    UINTN copy = len < avail ? len : avail;
    memcpy(gDeferredLog + gDeferredLogLen, buf, copy);
    gDeferredLogLen += copy;
  }
}

static void DeferredLogStr(const char* s) {
  char buf[320];
  UINTN n = 0;
  while (s[n] && n < sizeof(buf) - 2) { buf[n] = s[n]; n++; }
  buf[n++] = '\r'; buf[n++] = '\n';
  DeferredWrite(buf, n);
}

static void DeferredLogHex(const char* label, UINT64 v) {
  char buf[320];
  UINTN n = 0;
  while (*label && n < sizeof(buf) - 20) buf[n++] = *label++;
  buf[n++] = '0'; buf[n++] = 'x';
  for (INT32 i = 15; i >= 0; i--) {
    UINTN nib = (UINTN)((v >> (i * 4)) & 0xF);
    buf[n++] = (char)(nib < 10 ? ('0' + nib) : ('A' + nib - 10));
  }
  buf[n++] = '\r'; buf[n++] = '\n';
  DeferredWrite(buf, n);
}

static void FlushDeferredLog(void) {
  if (gDeferredFlushed) return;
  gDeferredFlushed = TRUE;
  if (gDeferredLogLen > 0) {
    LogWrite(gDeferredLog, gDeferredLogLen);
  }
}

static void LogBlLdrCall(UINTN callNo, UINT32 status, UINT64 outArg,
                         UINT64 entry, UINT64 imageBase, UINT32 imageSize,
                         BOOLEAN hvixCandidate) {
  char buf[256];
  UINTN n = 0;
  n = AppendLogText(buf, n, sizeof(buf) - 2, "[hvix64patch] BlLdrLoadImage call=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, callNo);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " status=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, status);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " a9=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, outArg);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " entry=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, entry);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " base=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, imageBase);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " size=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, imageSize);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " hvix_candidate=");
  if (n < sizeof(buf) - 2) buf[n++] = hvixCandidate ? '1' : '0';
  buf[n++] = '\r'; buf[n++] = '\n';
  DeferredWrite(buf, n);
}

static BOOLEAN IsValidPtr(UINT64 p) {
  if (p < 0x1000ULL) return FALSE;
  return (p < 0x0000800000000000ULL) || (p >= 0xFFFF800000000000ULL);
}

static UINT64 ReadCr0(void) {
  UINT64 v;
  __asm__ __volatile__("mov %%cr0, %0" : "=r"(v));
  return v;
}
static void WriteCr0(UINT64 v) {
  __asm__ __volatile__("mov %0, %%cr0" :: "r"(v) : "memory");
}
static UINT64 ReadCr4(void) {
  UINT64 v;
  __asm__ __volatile__("mov %%cr4, %0" : "=r"(v));
  return v;
}
static void WriteCr4(UINT64 v) {
  __asm__ __volatile__("mov %0, %%cr4" :: "r"(v) : "memory");
}
static UINT64 ReadRflags(void) {
  UINT64 v;
  __asm__ __volatile__("pushfq; popq %0" : "=r"(v));
  return v;
}
static void WriteRflags(UINT64 v) {
  __asm__ __volatile__("pushq %0; popfq" :: "r"(v) : "memory", "cc");
}
static void DisableInterrupts(void) {
  __asm__ __volatile__("cli" ::: "memory");
}
static void SerializeCpu(void) {
  UINT32 eax = 0, ebx = 0, ecx = 0, edx = 0;
  __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) :: "memory");
}
static void WriteWp(void* dst, const void* src, UINTN size) {
  UINT64 rflags = ReadRflags();
  DisableInterrupts();
  UINT64 cr0 = ReadCr0();
  BOOLEAN wp = (cr0 & 0x10000ULL) != 0;
  UINT64 cr4 = 0;
  BOOLEAN cet = FALSE;
  if (wp) {
    cr4 = ReadCr4();
    cet = (cr4 & (1ULL << 23)) != 0;
    if (cet) WriteCr4(cr4 & ~(1ULL << 23));
    WriteCr0(cr0 & ~0x10000ULL);
  }
  memcpy(dst, src, size);
  if (wp) {
    WriteCr0(cr0);
    if (cet) WriteCr4(cr4);
  } else {
    SerializeCpu();
  }
  WriteRflags(rflags);
}

static void UpdateBootServicesCrc(void) {
  if (!gBS || !gBS->CalculateCrc32) return;
  UINT32 zero = 0;
  UINT32 crc = 0;
  WriteWp((void*)&gBS->Hdr.CRC32, &zero, sizeof(zero));
  if (!EFI_ERROR(gBS->CalculateCrc32(gBS, (UINTN)gBS->Hdr.HeaderSize, &crc))) {
    WriteWp((void*)&gBS->Hdr.CRC32, &crc, sizeof(crc));
  }
}

//
// Minimal PE parsing
//
typedef struct {
  UINT16 e_magic;
  UINT16 e_cblp;
  UINT16 e_cp;
  UINT16 e_crlc;
  UINT16 e_cparhdr;
  UINT16 e_minalloc;
  UINT16 e_maxalloc;
  UINT16 e_ss;
  UINT16 e_sp;
  UINT16 e_csum;
  UINT16 e_ip;
  UINT16 e_cs;
  UINT16 e_lfarlc;
  UINT16 e_ovno;
  UINT16 e_res[4];
  UINT16 e_oemid;
  UINT16 e_oeminfo;
  UINT16 e_res2[10];
  UINT32 e_lfanew;
} DOS_HEADER;

typedef struct {
  UINT16 Machine;
  UINT16 NumberOfSections;
  UINT32 TimeDateStamp;
  UINT32 PointerToSymbolTable;
  UINT32 NumberOfSymbols;
  UINT16 SizeOfOptionalHeader;
  UINT16 Characteristics;
} FILE_HEADER;

typedef struct {
  UINT16 Magic;
  UINT8  MajorLinkerVersion;
  UINT8  MinorLinkerVersion;
  UINT32 SizeOfCode;
  UINT32 SizeOfInitializedData;
  UINT32 SizeOfUninitializedData;
  UINT32 AddressOfEntryPoint;
  UINT32 BaseOfCode;
  UINT64 ImageBase;
  UINT32 SectionAlignment;
  UINT32 FileAlignment;
  UINT16 MajorOperatingSystemVersion;
  UINT16 MinorOperatingSystemVersion;
  UINT16 MajorImageVersion;
  UINT16 MinorImageVersion;
  UINT16 MajorSubsystemVersion;
  UINT16 MinorSubsystemVersion;
  UINT32 Win32VersionValue;
  UINT32 SizeOfImage;
  UINT32 SizeOfHeaders;
  UINT32 CheckSum;
  UINT16 Subsystem;
  UINT16 DllCharacteristics;
  UINT64 SizeOfStackReserve;
  UINT64 SizeOfStackCommit;
  UINT64 SizeOfHeapReserve;
  UINT64 SizeOfHeapCommit;
  UINT32 LoaderFlags;
  UINT32 NumberOfRvaAndSizes;
  struct { UINT32 VirtualAddress; UINT32 Size; } DataDirectory[16];
} OPTIONAL_HEADER64;

typedef struct {
  UINT32 Signature;
  FILE_HEADER FileHeader;
  OPTIONAL_HEADER64 OptionalHeader;
} NT_HEADERS;

typedef struct {
  UINT8 Name[8];
  UINT32 VirtualSize;
  UINT32 VirtualAddress;
  UINT32 SizeOfRawData;
  UINT32 PointerToRawData;
  UINT32 PointerToRelocations;
  UINT32 PointerToLinenumbers;
  UINT16 NumberOfRelocations;
  UINT16 NumberOfLinenumbers;
  UINT32 Characteristics;
} SECTION_HEADER;

typedef struct {
  UINT32 Characteristics;
  UINT32 TimeDateStamp;
  UINT16 MajorVersion;
  UINT16 MinorVersion;
  UINT32 Name;
  UINT32 Base;
  UINT32 NumberOfFunctions;
  UINT32 NumberOfNames;
  UINT32 AddressOfFunctions;
  UINT32 AddressOfNames;
  UINT32 AddressOfNameOrdinals;
} EXPORT_DIRECTORY;

typedef struct {
  UINT32 BeginAddress;
  UINT32 EndAddress;
  UINT32 UnwindInfoAddress;
} RUNTIME_FUNCTION;

static NT_HEADERS* PeHeaders(void* ImageBase, UINTN MaxSize) {
  if (!IsValidPtr((UINT64)(UINTN)ImageBase)) return NULL;
  if (MaxSize && MaxSize < sizeof(DOS_HEADER)) return NULL;
  DOS_HEADER* dos = (DOS_HEADER*)ImageBase;
  if (dos->e_magic != 0x5A4D) return NULL;
  if (dos->e_lfanew < sizeof(DOS_HEADER) || dos->e_lfanew > 0x4000U) return NULL;
  if (MaxSize && (UINTN)dos->e_lfanew + sizeof(NT_HEADERS) > MaxSize) return NULL;
  NT_HEADERS* nt = (NT_HEADERS*)((UINT8*)ImageBase + dos->e_lfanew);
  if (nt->Signature != 0x00004550) return NULL;
  if (nt->OptionalHeader.Magic != 0x20B) return NULL;
  if (nt->OptionalHeader.SizeOfImage < dos->e_lfanew + sizeof(NT_HEADERS)) return NULL;
  if (nt->OptionalHeader.SizeOfImage > 0x40000000U) return NULL;
  return nt;
}

static BOOLEAN SectionNameEquals(const UINT8* a, const char* b) {
  UINTN len = 0;
  while (b[len]) len++;
  for (UINTN i = 0; i < 8; i++) {
    char c = (i < len) ? b[i] : 0;
    if ((char)a[i] != c) return FALSE;
  }
  return TRUE;
}

static SECTION_HEADER* FindSection(void* ImageBase, NT_HEADERS* nt, UINT32 ImageSize, const char* name) {
  if (nt->FileHeader.SizeOfOptionalHeader < sizeof(OPTIONAL_HEADER64)) return NULL;
  UINTN secOff = (UINTN)((UINT8*)&nt->OptionalHeader - (UINT8*)ImageBase) + nt->FileHeader.SizeOfOptionalHeader;
  UINTN secBytes = (UINTN)nt->FileHeader.NumberOfSections * sizeof(SECTION_HEADER);
  if (secOff > ImageSize || secBytes > ImageSize - secOff) return NULL;
  SECTION_HEADER* sec = (SECTION_HEADER*)((UINT8*)ImageBase + secOff);
  for (UINT16 i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
    if (SectionNameEquals(sec->Name, name)) return sec;
  }
  return NULL;
}

static void* GetExport(void* ImageBase, UINTN MaxSize, const char* Name) {
  NT_HEADERS* nt = PeHeaders(ImageBase, MaxSize);
  if (!nt) return NULL;
  if (nt->OptionalHeader.NumberOfRvaAndSizes == 0) return NULL;
  UINT32 imgLimit = nt->OptionalHeader.SizeOfImage;
  if (MaxSize && MaxSize < imgLimit) imgLimit = (UINT32)MaxSize;
  UINT32 expRva = nt->OptionalHeader.DataDirectory[0].VirtualAddress;
  UINT32 expSize = nt->OptionalHeader.DataDirectory[0].Size;
  if (!expRva || !expSize) return NULL;
  if (expRva >= imgLimit || sizeof(EXPORT_DIRECTORY) > imgLimit - expRva) return NULL;
  EXPORT_DIRECTORY* exp = (EXPORT_DIRECTORY*)((UINT8*)ImageBase + expRva);
  if (exp->NumberOfNames > 65536U || exp->NumberOfFunctions > 65536U) return NULL;
  if (exp->AddressOfFunctions >= imgLimit || (UINT64)exp->NumberOfFunctions * 4ULL > imgLimit - exp->AddressOfFunctions) return NULL;
  if (exp->AddressOfNames >= imgLimit || (UINT64)exp->NumberOfNames * 4ULL > imgLimit - exp->AddressOfNames) return NULL;
  if (exp->AddressOfNameOrdinals >= imgLimit || (UINT64)exp->NumberOfNames * 2ULL > imgLimit - exp->AddressOfNameOrdinals) return NULL;
  UINT32* funcs = (UINT32*)((UINT8*)ImageBase + exp->AddressOfFunctions);
  UINT32* names = (UINT32*)((UINT8*)ImageBase + exp->AddressOfNames);
  UINT16* ords = (UINT16*)((UINT8*)ImageBase + exp->AddressOfNameOrdinals);
  for (UINT32 i = 0; i < exp->NumberOfNames; i++) {
    UINT32 nameRva = names[i];
    if (nameRva >= imgLimit) continue;
    const char* n = (const char*)((UINT8*)ImageBase + nameRva);
    UINT32 maxLen = imgLimit - nameRva;
    UINT32 j = 0;
    while (j < maxLen && Name[j] && n[j] == Name[j]) j++;
    if (j < maxLen && Name[j] == 0 && n[j] == 0) {
      UINT16 ord = ords[i];
      if (ord >= exp->NumberOfFunctions) return NULL;
      UINT32 rva = funcs[ord];
      if (rva >= imgLimit) return NULL;
      if (rva >= expRva && rva < expRva + expSize) return NULL; // forwarder
      return (UINT8*)ImageBase + rva;
    }
  }
  return NULL;
}

static void* FindFunctionStart(void* ImageBase, NT_HEADERS* nt, void* Address) {
  UINT32 sizeImage = nt->OptionalHeader.SizeOfImage;
  SECTION_HEADER* pd = FindSection(ImageBase, nt, sizeImage, ".pdata");
  if (!pd || pd->VirtualAddress >= sizeImage || pd->VirtualSize > sizeImage - pd->VirtualAddress) return NULL;
  UINTN addrOff = (UINTN)((UINT8*)Address - (UINT8*)ImageBase);
  if (addrOff >= sizeImage) return NULL;
  UINT32 targetRva = (UINT32)addrOff;
  RUNTIME_FUNCTION* rf = (RUNTIME_FUNCTION*)((UINT8*)ImageBase + pd->VirtualAddress);
  UINT32 count = pd->VirtualSize / sizeof(RUNTIME_FUNCTION);
  for (UINT32 i = 0; i < count; i++) {
    if (rf[i].BeginAddress <= targetRva && targetRva < rf[i].EndAddress && rf[i].BeginAddress < sizeImage) {
      return (UINT8*)ImageBase + rf[i].BeginAddress;
    }
  }
  return NULL;
}

static UINT32 FindFunctionSize(void* ImageBase, NT_HEADERS* nt, UINT32 TargetRva) {
  UINT32 sizeImage = nt->OptionalHeader.SizeOfImage;
  SECTION_HEADER* pd = FindSection(ImageBase, nt, sizeImage, ".pdata");
  if (!pd || pd->VirtualAddress >= sizeImage || pd->VirtualSize > sizeImage - pd->VirtualAddress) return 0;
  RUNTIME_FUNCTION* rf = (RUNTIME_FUNCTION*)((UINT8*)ImageBase + pd->VirtualAddress);
  UINT32 count = pd->VirtualSize / sizeof(RUNTIME_FUNCTION);
  for (UINT32 i = 0; i < count; i++) {
    if (rf[i].BeginAddress <= TargetRva && TargetRva < rf[i].EndAddress && rf[i].EndAddress <= sizeImage) {
      return rf[i].EndAddress - TargetRva;
    }
  }
  return 0;
}

static void* FindPatternFrom(void* ImageBase, NT_HEADERS* nt, UINTN Start, const UINT8* Pattern, UINTN PatternSize) {
  UINT8* start = (UINT8*)ImageBase;
  UINTN size = nt->OptionalHeader.SizeOfImage;
  for (UINTN i = Start; i + PatternSize <= size; i++) {
    if (memcmp(start + i, Pattern, PatternSize) == 0) return start + i;
  }
  return NULL;
}

//
// Inline hook helpers
//
static void InstallHook(void* Target, void* Hook, UINT8* Backup) {
  memcpy(Backup, Target, sizeof(gHookTemplate));
  UINT8 patch[sizeof(gHookTemplate)];
  memcpy(patch, gHookTemplate, sizeof(patch));
  UINT64 addr = (UINT64)Hook;
  memcpy(patch + 2, &addr, 8);
  WriteWp(Target, patch, sizeof(patch));
}
static void UninstallHook(void* Target, const UINT8* Backup) {
  WriteWp(Target, Backup, sizeof(gHookTemplate));
}

//
// Bootmgfw!ImgArchStartBootApplication hook
//
typedef EFI_STATUS (EFIAPI *BL_APP_START)(void* AppEntry, void* ImageBase, UINT32 ImageSize, UINT32 BootOption, void* ReturnArguments);

static void* gBootAppEntry = NULL;
static UINT8 gBootAppBackup[sizeof(gHookTemplate)] = {0};

static EFI_STATUS EFIAPI HookedBootApp(void* AppEntry, void* ImageBase, UINT32 ImageSize, UINT32 BootOption, void* ReturnArguments);

//
// Winload!BlLdrLoadImage hook
//
// BlLdrLoadImage loads many different images (DLLs, boot drivers, the kernel
// and hvix64).  Its argument count grew over Windows releases: 10.0.26100.6905
// used 9 parameters, while 10.0.26100.9974 uses 17.  The hook therefore
// forwards a generous, fixed argument list so the original function always
// sees its real stack arguments unchanged.  The 9th argument is the output
// KLDR_DATA_TABLE_ENTRY pointer for every known build.
//
#define HV_LDR_ARG_LIST \
  UINT64 a1, UINT64 a2, UINT64 a3, UINT64 a4, UINT64 a5, UINT64 a6, UINT64 a7, UINT64 a8, \
  UINT64 a9, UINT64 a10, UINT64 a11, UINT64 a12, UINT64 a13, UINT64 a14, UINT64 a15, UINT64 a16, \
  UINT64 a17, UINT64 a18, UINT64 a19, UINT64 a20
#define HV_LDR_ARG_FWD \
  a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, \
  a17, a18, a19, a20

typedef EFI_STATUS (EFIAPI *BL_LDR_LOAD_IMAGE)(HV_LDR_ARG_LIST);

static void* gBlLdrEntry = NULL;
static UINT8 gBlLdrBackup[sizeof(gHookTemplate)] = {0};
static void* gPatchedHvixBase = NULL;
static UINTN gBlLdrCallCount = 0;
static BOOLEAN gHvixDone = FALSE;

typedef struct {
  UINT8  pad0[0x30];
  void*  DllBase;
  void*  EntryPoint;
  UINT32 SizeOfImage;
} KLDR_ENTRY_MIN;

static BOOLEAN PathCouldBeHvix64(UINT64 pathPtr) {
  if (!IsValidPtr(pathPtr)) return TRUE;
  const CHAR16* s = (const CHAR16*)(UINTN)pathPtr;
  CHAR16 buf[260];
  UINTN len = 0;
  while (len < 259) {
    CHAR16 c = s[len];
    if (c == 0) break;
    if (c < 0x20 || c > 0x7E) return TRUE;
    buf[len++] = c;
  }
  if (len == 0 || (len == 259 && s[len] != 0)) return TRUE;
  buf[len] = 0;
  if (StrEndsWith(buf, L"hvix64.exe")) return TRUE;
  if (StrEndsWith(buf, L".dll") || StrEndsWith(buf, L".sys") ||
      StrEndsWith(buf, L".exe") || StrEndsWith(buf, L".efi") ||
      StrEndsWith(buf, L".nls") || StrEndsWith(buf, L".bin")) {
    return FALSE;
  }
  return TRUE;
}

static BOOLEAN LooksLikeHvix64(void* ImageBase, UINTN MaxSize, NT_HEADERS* nt) {
  if (GetExport(ImageBase, MaxSize, "HvImageInfo") || GetExport(ImageBase, MaxSize, "VmxBootInfo")) return TRUE;
  // Fallback: older/hidden-export builds still keep this image layout.
  return nt->OptionalHeader.SizeOfImage == 0x415000;
}

static void LogMsrPatch(UINT32 msr, UINT32 idx, UINT16 oldPol, UINT16 newPol,
                        UINT64 oldMask, UINT64 newMask, BOOLEAN hasMask) {
  char buf[256];
  UINTN n = 0;
  n = AppendLogText(buf, n, sizeof(buf) - 2, "[hvix64patch] patched MSR ");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, msr);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " idx=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, idx);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " pol=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, oldPol);
  n = AppendLogText(buf, n, sizeof(buf) - 2, "->");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, newPol);
  if (hasMask) {
    n = AppendLogText(buf, n, sizeof(buf) - 2, " mask=");
    n = AppendLogHex(buf, n, sizeof(buf) - 2, oldMask);
    n = AppendLogText(buf, n, sizeof(buf) - 2, "->");
    n = AppendLogHex(buf, n, sizeof(buf) - 2, newMask);
  }
  buf[n++] = '\r'; buf[n++] = '\n';
  DeferredWrite(buf, n);
}

static BOOLEAN PatchHvix64(void* EntryPtr) {
  if (!IsValidPtr((UINT64)(UINTN)EntryPtr)) {
    DeferredLogStr("[hvix64patch] BlLdrLoadImage returned a null/invalid entry");
    return FALSE;
  }
  KLDR_ENTRY_MIN* e = (KLDR_ENTRY_MIN*)EntryPtr;
  if (!IsValidPtr((UINT64)(UINTN)e->DllBase)) {
    DeferredLogHex("[hvix64patch] loaded entry has null/invalid DllBase, entry ", (UINT64)(UINTN)EntryPtr);
    return FALSE;
  }
  NT_HEADERS* nt = PeHeaders(e->DllBase, e->SizeOfImage);
  if (!nt) {
    DeferredLogHex("[hvix64patch] loaded image has invalid PE headers, base ", (UINT64)(UINTN)e->DllBase);
    return FALSE;
  }
  if (!LooksLikeHvix64(e->DllBase, e->SizeOfImage, nt)) return FALSE;
  if (e->DllBase == gPatchedHvixBase) {
    DeferredLogHex("[hvix64patch] hvix64.exe already patched at base ", (UINT64)(UINTN)e->DllBase);
    return TRUE;
  }
  DeferredLogHex("[hvix64patch] hvix64 image base ", (UINT64)(UINTN)e->DllBase);

  UINT32 sizeImage = nt->OptionalHeader.SizeOfImage;
  SECTION_HEADER* text = FindSection(e->DllBase, nt, sizeImage, ".text");
  if (!text) { DeferredLogStr("[hvix64patch] hvix64 .text not found"); return TRUE; }

  UINT32 textRva = text->VirtualAddress;
  UINT32 textSize = text->VirtualSize ? text->VirtualSize : text->SizeOfRawData;
  if (textRva >= sizeImage) {
    DeferredLogHex("[hvix64patch] hvix64 .text RVA outside image, RVA ", textRva);
    return TRUE;
  }
  if (textSize > sizeImage - textRva) textSize = sizeImage - textRva;

  UINT32 callRva = 0;
  UINT8* call = (UINT8*)HvFindMsr150Call((HV_U8*)e->DllBase, textRva, textSize, sizeImage, &callRva);
  if (!call) {
    DeferredLogStr("[hvix64patch] hvix64 MSR 0x150 policy call not found (unsupported build)");
    return TRUE;
  }

  UINT32 fnRva = HvCallTargetRva((const HV_U8*)e->DllBase, call);
  UINT32 fnSize = FindFunctionSize(e->DllBase, nt, fnRva);
  HV_MSR_TABLES tables;
  if (!HvLocateMsrTables((const HV_U8*)e->DllBase, textRva, textSize, sizeImage,
                         callRva, fnRva, fnSize, &tables)) {
    DeferredLogStr("[hvix64patch] hvix64 MSR policy tables not found (unsupported build)");
    return TRUE;
  }

  DeferredLogHex("[hvix64patch] hvix64 MSR 0x150 call RVA ", tables.CallRva);
  DeferredLogHex("[hvix64patch] hvix64 HvSetMsrPolicy RVA ", tables.SetPolicyFnRva);
  DeferredLogHex("[hvix64patch] hvix64 MSR range table RVA ", tables.RangeTableRva);
  DeferredLogHex("[hvix64patch] hvix64 MSR policy table RVA ", tables.PolicyTableRva);
  DeferredLogHex("[hvix64patch] hvix64 MSR mask table RVA ", tables.CpuMaskTableRva);
  DeferredLogHex("[hvix64patch] hvix64 MSR entry count ", tables.EntryCount);

  static const UINT32 targetMsrs[4] = {0x150U, 0x1AEU, 0x650U, 0x651U};
  for (UINTN i = 0; i < 4; i++) {
    UINT32 idx = 0;
    if (!HvFindMsrRangeIndex((const HV_U8*)e->DllBase, tables.RangeTableRva,
                             tables.EntryCount, targetMsrs[i], &idx)) {
      continue;
    }
    UINT8* polPtr = (UINT8*)e->DllBase + tables.PolicyTableRva + (UINTN)idx * 2;
    UINT16 oldPol = HvReadU16(polPtr);
    UINT16 newPol = (UINT16)HV_MSR_POLICY_PASS_THROUGH;
    WriteWp(polPtr, &newPol, sizeof(newPol));

    UINT64 oldMask = 0;
    UINT64 newMask = 0;
    BOOLEAN hasMask = (tables.CpuMaskTableRva != 0);
    if (hasMask) {
      UINT8* maskPtr = (UINT8*)e->DllBase + tables.CpuMaskTableRva + (UINTN)idx * 8;
      oldMask = HvReadU64(maskPtr);
      newMask = oldMask | HV_MSR_CPUMASK_ALL_INTEL;
      WriteWp(maskPtr, &newMask, sizeof(newMask));
    }
    LogMsrPatch(targetMsrs[i], idx, oldPol, newPol, oldMask, newMask, hasMask);
  }

  gPatchedHvixBase = e->DllBase;
  DeferredLogStr("[hvix64patch] hvix64.exe MSR policy table patched (4 MSRs)");
  return TRUE;
}

static EFI_STATUS EFIAPI HookedBlLdrLoadImage(HV_LDR_ARG_LIST) {
  UINTN callNo = ++gBlLdrCallCount;
  UninstallHook(gBlLdrEntry, gBlLdrBackup);
  if (callNo == 1) DeferredLogStr("[hvix64patch] BlLdrLoadImage hook entered");
  EFI_STATUS st = ((BL_LDR_LOAD_IMAGE)gBlLdrEntry)(HV_LDR_ARG_FWD);

  UINT32 ntStatus = (UINT32)st;
  BOOLEAN ok = ((INT32)ntStatus >= 0);
  UINT64 entry = 0;
  UINT64 imageBase = 0;
  UINT32 imageSize = 0;
  BOOLEAN hvixCandidate = FALSE;
  if (ok && IsValidPtr(a9) && PathCouldBeHvix64(a3)) {
    entry = (UINT64)*(void**)(UINTN)a9;
    if (IsValidPtr(entry)) {
      KLDR_ENTRY_MIN* loaded = (KLDR_ENTRY_MIN*)(UINTN)entry;
      imageBase = (UINT64)(UINTN)loaded->DllBase;
      imageSize = loaded->SizeOfImage;
      hvixCandidate = PatchHvix64((void*)(UINTN)entry);
      if (hvixCandidate) {
        gHvixDone = TRUE;
        LogBlLdrCall(callNo, ntStatus, a9, entry, imageBase, imageSize, hvixCandidate);
        DeferredLogStr("[hvix64patch] unhooked winload!BlLdrLoadImage");
      }
    }
  }

  if (!gHvixDone) {
    InstallHook(gBlLdrEntry, (void*)&HookedBlLdrLoadImage, gBlLdrBackup);
  }
  return st;
}

static EFI_STATUS PatchWinloadEx(void* ImageBase, UINT32 ImageSize, BOOLEAN logBootApp) {
  void* fn = GetExport(ImageBase, ImageSize, "BlLdrLoadImage");
  if (fn) {
    gBlLdrEntry = fn;
    InstallHook(fn, (void*)&HookedBlLdrLoadImage, gBlLdrBackup);
    Print(L"[hvix64patch] hooked winload!BlLdrLoadImage\r\n");
  }

  char buf[512];
  UINTN n = 0;
  if (logBootApp) {
    n = AppendLogText(buf, n, sizeof(buf) - 2, "[hvix64patch] bootmgfw start hook entered\r\n");
  }
  n = AppendLogText(buf, n, sizeof(buf) - 2, "[hvix64patch] diag driver=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, gDriverBase);
  n = AppendLogText(buf, n, sizeof(buf) - 2, " cr0=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, ReadCr0());
  n = AppendLogText(buf, n, sizeof(buf) - 2, " cr4=");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, ReadCr4());
  n = AppendLogText(buf, n, sizeof(buf) - 2, " serial=");
  if (n < sizeof(buf) - 2) buf[n++] = gSerialPresent ? '1' : '0';
  n = AppendLogText(buf, n, sizeof(buf) - 2, "\r\n[hvix64patch] winload image base ");
  n = AppendLogHex(buf, n, sizeof(buf) - 2, (UINT64)(UINTN)ImageBase);
  if (fn) {
    n = AppendLogText(buf, n, sizeof(buf) - 2, "\r\n[hvix64patch] hooked winload!BlLdrLoadImage ");
    n = AppendLogHex(buf, n, sizeof(buf) - 2, (UINT64)(UINTN)fn);
  } else {
    n = AppendLogText(buf, n, sizeof(buf) - 2, "\r\n[hvix64patch] winload!BlLdrLoadImage not found");
  }
  if (n + 2 <= sizeof(buf)) {
    buf[n++] = '\r'; buf[n++] = '\n';
  }
  LogWrite(buf, n);

  return fn ? EFI_SUCCESS : EFI_NOT_FOUND;
}

#ifdef HV_TEST
static EFI_STATUS PatchWinload(void* ImageBase) {
  return PatchWinloadEx(ImageBase, 0, FALSE);
}
#endif

static EFI_STATUS EFIAPI HookedBootApp(void* AppEntry, void* ImageBase, UINT32 ImageSize, UINT32 BootOption, void* ReturnArguments) {
  UninstallHook(gBootAppEntry, gBootAppBackup);
  gHvixDone = FALSE;
  gPatchedHvixBase = NULL;
  gBlLdrCallCount = 0;
  gDeferredLogLen = 0;
  gDeferredFlushed = FALSE;
  PatchWinloadEx(ImageBase, ImageSize, TRUE);
  EFI_STATUS st = ((BL_APP_START)gBootAppEntry)(AppEntry, ImageBase, ImageSize, BootOption, ReturnArguments);
  InstallHook(gBootAppEntry, (void*)&HookedBootApp, gBootAppBackup);
  return st;
}

//
// Patch bootmgfw.efi after it is loaded
//
// The MSR-policy signature can occur more than once in newer bootmgfw builds.
// ImgArchStartBootApplication is the function that saves its (rcx, rdx, r8d)
// arguments into the shadow space, so prefer a match whose containing function
// has that prologue and fall back to the first match otherwise.
static BOOLEAN LooksLikeBootAppStart(void* Fn) {
  const UINT8* p = (const UINT8*)Fn;
  BOOLEAN saveRdx = FALSE, saveR8 = FALSE;
  for (UINTN i = 0; i + 4 <= 0x20; i++) {
    if (p[i] == 0x48 && p[i+1] == 0x89 && p[i+2] == 0x50 && p[i+3] == 0x10) saveRdx = TRUE;
    if (p[i] == 0x44 && p[i+1] == 0x89 && p[i+2] == 0x40 && p[i+3] == 0x18) saveR8 = TRUE;
  }
  return saveRdx && saveR8;
}

static BOOLEAN PatchBootmgfw(void* ImageBase, UINTN ImageSize) {
  LogHex("[hvix64patch] bootmgfw image base ", (UINT64)ImageBase);
  NT_HEADERS* nt = PeHeaders(ImageBase, ImageSize);
  if (!nt) return FALSE;
  static const UINT8 sig[] = {0x41, 0xB8, 0x09, 0x00, 0x00, 0xD0};
  UINT32 size = nt->OptionalHeader.SizeOfImage;
  if (ImageSize && ImageSize < size) size = (UINT32)ImageSize;
  void* firstStart = NULL;
  void* chosen = NULL;
  UINT32 off = 0;
  while (off + sizeof(sig) <= size) {
    void* found = FindPatternFrom(ImageBase, nt, off, sig, sizeof(sig));
    if (!found) break;
    UINTN foundRva = (UINTN)((UINT8*)found - (UINT8*)ImageBase);
    void* start = FindFunctionStart(ImageBase, nt, found);
    if (start) {
      if (!firstStart) firstStart = start;
      if (LooksLikeBootAppStart(start)) { chosen = start; break; }
    }
    off = (UINT32)foundRva + 1;
  }
  if (!chosen) chosen = firstStart;
  if (!chosen) {
    Print(L"[hvix64patch] bootmgfw signature not found\r\n");
    LogStr("[hvix64patch] bootmgfw signature not found");
    return FALSE;
  }
  gBootAppEntry = chosen;
  InstallHook(chosen, (void*)&HookedBootApp, gBootAppBackup);
  Print(L"[hvix64patch] hooked bootmgfw!ImgArchStartBootApplication\r\n");
  LogHex("[hvix64patch] hooked bootmgfw entry ", (UINT64)chosen);
  return TRUE;
}

static BOOLEAN DevicePathFileName(EFI_DEVICE_PATH_PROTOCOL* Dp, CHAR16* Out, UINTN OutChars) {
  if (!Dp) return FALSE;
  UINT8* p = (UINT8*)Dp;
  while (1) {
    EFI_DEVICE_PATH_PROTOCOL* node = (EFI_DEVICE_PATH_PROTOCOL*)p;
    UINTN len = node->Length[0] | ((UINTN)node->Length[1] << 8);
    if (len < 4) return FALSE;
    if (node->Type == 0x04 && node->SubType == 0x04) {
      CHAR16* name = (CHAR16*)(p + 4);
      UINTN i = 0;
      while (name[i] && i + 1 < OutChars) { Out[i] = name[i]; i++; }
      Out[i] = 0;
      return TRUE;
    }
    if (node->Type == 0x7F && node->SubType == 0xFF) break;
    p += len;
  }
  return FALSE;
}

static EFI_STATUS EFIAPI HookedLoadImage(BOOLEAN BootPolicy, EFI_HANDLE ParentImageHandle, void* DevicePath, void* SourceBuffer, UINTN SourceSize, EFI_HANDLE* ImageHandle) {
  EFI_STATUS LoadStatus = gOriginalLoadImage(BootPolicy, ParentImageHandle, DevicePath, SourceBuffer, SourceSize, ImageHandle);
  if (!EFI_ERROR(LoadStatus) && ImageHandle && *ImageHandle) {
    EFI_LOADED_IMAGE_PROTOCOL* li = NULL;
    EFI_STATUS InfoStatus = gBS->OpenProtocol(*ImageHandle, &gEfiLoadedImageProtocolGuid, (void**)&li, gImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
    if (!EFI_ERROR(InfoStatus) && li) {
      CHAR16 name[256];
      BOOLEAN haveName = DevicePathFileName(li->FilePath, name, 256);
      BOOLEAN isBootmgfwName = haveName && StrEndsWith(name, L"bootmgfw.efi");
      /* An unnamed (source-buffer) image reached through our loader is
         bootmgfw; do not misidentify winload, which also carries the
         ImgArchStartBootApplication signature. */
      BOOLEAN probeUnnamed = !haveName && !GetExport(li->ImageBase, (UINTN)li->ImageSize, "BlLdrLoadImage");
      if (isBootmgfwName || probeUnnamed) {
        PatchBootmgfw(li->ImageBase, (UINTN)li->ImageSize);
      }
    }
  }
  return LoadStatus;
}

static void UnhookAllBootServices(void) {
  BOOLEAN changed = FALSE;
  if (gLoadImageHooked && gOriginalLoadImage) {
    WriteWp((void*)&gBS->LoadImage, &gOriginalLoadImage, sizeof(gOriginalLoadImage));
    gLoadImageHooked = FALSE;
    changed = TRUE;
  }
  if (gGetMemoryMapHooked && gOriginalGetMemoryMap) {
    WriteWp((void*)&gBS->GetMemoryMap, &gOriginalGetMemoryMap, sizeof(gOriginalGetMemoryMap));
    gGetMemoryMapHooked = FALSE;
    changed = TRUE;
  }
  if (gExitBootServicesHooked && gOriginalExitBootServices) {
    WriteWp((void*)&gBS->ExitBootServices, &gOriginalExitBootServices, sizeof(gOriginalExitBootServices));
    gExitBootServicesHooked = FALSE;
    changed = TRUE;
  }
  if (changed) UpdateBootServicesCrc();
}

static EFI_STATUS EFIAPI HookedGetMemoryMap(
  UINTN* MemoryMapSize,
  void* MemoryMap,
  UINTN* MapKey,
  UINTN* DescriptorSize,
  UINT32* DescriptorVersion) {
  EFI_GET_MEMORY_MAP orig = gOriginalGetMemoryMap;
  if (!gDeferredFlushed && (gHvixDone || gBlLdrCallCount >= 16)) {
    if (gHvixDone) {
      UnhookAllBootServices();
      DeferredLogStr("[hvix64patch] GetMemoryMap flushing log");
    } else {
      if (gGetMemoryMapHooked && orig) {
        WriteWp((void*)&gBS->GetMemoryMap, &orig, sizeof(orig));
        gGetMemoryMapHooked = FALSE;
        UpdateBootServicesCrc();
      }
      DeferredLogStr("[hvix64patch] GetMemoryMap flushing log (hvix64 not seen)");
    }
    FlushDeferredLog();
  }
  return orig(MemoryMapSize, MemoryMap, MapKey, DescriptorSize, DescriptorVersion);
}

static EFI_STATUS EFIAPI HookedExitBootServices(EFI_HANDLE ImageHandle, UINTN MapKey) {
  EFI_EXIT_BOOT_SERVICES orig = gOriginalExitBootServices;
  UnhookAllBootServices();
  return orig(ImageHandle, MapKey);
}

EFI_STATUS EFIAPI DriverEntry(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  gST = SystemTable;
  gBS = SystemTable->BootServices;
  gImageHandle = ImageHandle;

  void* Existing = NULL;
  if (!EFI_ERROR(gBS->LocateProtocol(&gHvPatchProtocolGuid, NULL, &Existing))) {
    Print(L"[hvix64patch] already loaded\r\n");
    return EFI_ALREADY_STARTED;
  }
  EFI_LOADED_IMAGE_PROTOCOL* selfLi = NULL;
  if (!EFI_ERROR(gBS->OpenProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, (void**)&selfLi, ImageHandle, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL)) && selfLi) {
    gDriverBase = (UINT64)(UINTN)selfLi->ImageBase;
  }
  gSerialPresent = ProbeSerial();

  gBS->InstallMultipleProtocolInterfaces(&ImageHandle, &gHvPatchProtocolGuid, &gHvPatchProtocol, NULL);
#ifdef HV_TEST
  gHvTestProtocol.Magic = 0x4856544553543031ULL;
  gHvTestProtocol.PatchWinload = TestPatchWinload;
  gBS->InstallMultipleProtocolInterfaces(&ImageHandle, &gHvTestProtocolGuid, &gHvTestProtocol, NULL);
#endif

  gOriginalLoadImage = gBS->LoadImage;
  EFI_LOAD_IMAGE hook = HookedLoadImage;
  WriteWp((void*)&gBS->LoadImage, &hook, sizeof(hook));
  gLoadImageHooked = TRUE;

  gOriginalGetMemoryMap = gBS->GetMemoryMap;
  EFI_GET_MEMORY_MAP gmmHook = HookedGetMemoryMap;
  WriteWp((void*)&gBS->GetMemoryMap, &gmmHook, sizeof(gmmHook));
  gGetMemoryMapHooked = TRUE;

  gOriginalExitBootServices = (EFI_EXIT_BOOT_SERVICES)gBS->ExitBootServices;
  EFI_EXIT_BOOT_SERVICES ebsHook = HookedExitBootServices;
  WriteWp((void*)&gBS->ExitBootServices, &ebsHook, sizeof(ebsHook));
  gExitBootServicesHooked = TRUE;

  UpdateBootServicesCrc();

  Print(L"[hvix64patch] driver active (runtime hvix64 patcher)\r\n");
  LogStr("[hvix64patch] driver active (runtime hvix64 patcher)");
  return EFI_SUCCESS;
}
