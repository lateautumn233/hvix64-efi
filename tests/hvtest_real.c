#include "efi_min.h"
#define BY_PROTOCOL 2
#define EFI_OPEN_PROTOCOL_GET_PROTOCOL 0x02
#define EFI_FILE_MODE_READ 1ULL
static EFI_SYSTEM_TABLE *gST=NULL; static EFI_BOOT_SERVICES *gBS=NULL;
static EFI_GUID gFsGuid={0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gFileInfoGuid={0x09576e92,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gTestGuid={0x9b2c4d6e,0x8f10,0x4a21,{0xb3,0x77,0x5c,0x02,0xe1,0x9a,0x46,0xd8}};
typedef struct { UINT64 Magic; EFI_STATUS (*PatchWinload)(void*); } HV_TEST_PROTOCOL;
typedef struct { UINT16 e_magic; UINT8 pad[0x3a]; UINT32 e_lfanew; } DOS;
typedef struct { UINT16 Machine, NumberOfSections; UINT32 TimeDateStamp, PointerToSymbolTable, NumberOfSymbols; UINT16 SizeOfOptionalHeader, Characteristics; } FH;
typedef struct { UINT16 Magic; UINT8 MajorLinkerVersion, MinorLinkerVersion; UINT32 SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode; UINT64 ImageBase; UINT32 SectionAlignment, FileAlignment; UINT16 MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion; UINT32 Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; UINT16 Subsystem, DllCharacteristics; UINT64 SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit; UINT32 LoaderFlags, NumberOfRvaAndSizes; struct { UINT32 VirtualAddress, Size; } DataDirectory[16]; } OH;
typedef struct { UINT32 Signature; FH FileHeader; OH OptionalHeader; } NT;
typedef struct { UINT8 Name[8]; UINT32 VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers; UINT16 NumberOfRelocations, NumberOfLinenumbers; UINT32 Characteristics; } SEC;
static void* memcpy(void* d,const void* s,UINTN n){UINT8*a=d;const UINT8*b=s;while(n--)*a++=*b++;return d;}
static void* memset(void* d,int c,UINTN n){UINT8*a=d;while(n--)*a++=(UINT8)c;return d;}
static void Print(const CHAR16* s){if(gST&&gST->ConOut&&s)gST->ConOut->OutputString(gST->ConOut,(CHAR16*)s);}
static EFI_STATUS FindFile(CHAR16* Path, EFI_FILE_PROTOCOL** Out){*Out=NULL;EFI_HANDLE* H=NULL;UINTN C=0;EFI_STATUS st=gBS->LocateHandleBuffer(BY_PROTOCOL,&gFsGuid,NULL,&C,&H);if(EFI_ERROR(st))return st;for(UINTN i=0;i<C;i++){EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* F=NULL;st=gBS->OpenProtocol(H[i],&gFsGuid,(void**)&F,NULL,NULL,EFI_OPEN_PROTOCOL_GET_PROTOCOL);if(EFI_ERROR(st)||!F)continue;EFI_FILE_PROTOCOL* R=NULL;st=F->OpenVolume(F,&R);if(EFI_ERROR(st)||!R)continue;EFI_FILE_PROTOCOL* File=NULL;st=R->Open(R,&File,Path,EFI_FILE_MODE_READ,0);R->Close(R);if(!EFI_ERROR(st)&&File){*Out=File;gBS->FreePool(H);return EFI_SUCCESS;}}gBS->FreePool(H);return EFI_NOT_FOUND;}
static EFI_STATUS ReadAll(EFI_FILE_PROTOCOL* F,void** B,UINTN* S){UINT64 I[128];UINTN IS=sizeof(I);EFI_STATUS st=F->GetInfo(F,&gFileInfoGuid,&IS,I);if(EFI_ERROR(st))return st;EFI_FILE_INFO* fi=(EFI_FILE_INFO*)I;UINTN Sz=(UINTN)fi->FileSize;void* Buf=NULL;st=gBS->AllocatePool(2,Sz?Sz:1,&Buf);if(EFI_ERROR(st))return st;UINTN Rd=Sz;st=F->Read(F,&Rd,Buf);if(EFI_ERROR(st)){gBS->FreePool(Buf);return st;}*B=Buf;*S=Rd;return EFI_SUCCESS;}
static void* MapPe(void* File, UINTN FileSize, UINTN* OutSize) {
  DOS* dos=(DOS*)File; if(dos->e_magic!=0x5A4D) return NULL;
  NT* nt=(NT*)((UINT8*)File+dos->e_lfanew); if(nt->Signature!=0x00004550) return NULL;
  UINTN Size=nt->OptionalHeader.SizeOfImage; void* Buf=NULL;
  if(EFI_ERROR(gBS->AllocatePool(2,Size,&Buf))) return NULL;
  memset(Buf,0,Size);
  UINTN Hdr=nt->OptionalHeader.SizeOfHeaders; if(Hdr>FileSize) Hdr=FileSize; memcpy(Buf,File,Hdr);
  SEC* sec=(SEC*)((UINT8*)&nt->OptionalHeader+nt->FileHeader.SizeOfOptionalHeader);
  for(UINT16 i=0;i<nt->FileHeader.NumberOfSections;i++){
    if(sec[i].SizeOfRawData && sec[i].PointerToRawData+sec[i].SizeOfRawData<=FileSize)
      memcpy((UINT8*)Buf+sec[i].VirtualAddress,(UINT8*)File+sec[i].PointerToRawData,sec[i].SizeOfRawData);
  }
  *OutSize=Size; return Buf;
}
EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable){gST=SystemTable;gBS=SystemTable->BootServices;
 EFI_FILE_PROTOCOL* F=NULL;EFI_STATUS st=FindFile(L"\\EFI\\Boot\\hvix64patch_test.efi",&F);if(EFI_ERROR(st)){Print(L"[real] driver not found\r\n");return st;}void* B=NULL;UINTN S=0;st=ReadAll(F,&B,&S);F->Close(F);EFI_HANDLE DH=NULL;st=gBS->LoadImage(FALSE,ImageHandle,NULL,B,S,&DH);gBS->FreePool(B);if(EFI_ERROR(st)){Print(L"[real] driver load fail\r\n");return st;}UINTN ES=0;CHAR16* ED=NULL;st=gBS->StartImage(DH,&ES,&ED);if(EFI_ERROR(st)){Print(L"[real] driver start fail\r\n");return st;}
 st=FindFile(L"\\winload.efi",&F);if(EFI_ERROR(st)){Print(L"[real] winload not found\r\n");return st;}st=ReadAll(F,&B,&S);F->Close(F);UINTN MappedSize=0;void* Mapped=MapPe(B,S,&MappedSize);gBS->FreePool(B);if(!Mapped){Print(L"[real] map failed\r\n");return EFI_LOAD_ERROR;}
 HV_TEST_PROTOCOL* T=NULL;st=gBS->LocateProtocol(&gTestGuid,NULL,(void**)&T);if(EFI_ERROR(st)||!T){Print(L"[real] test protocol missing\r\n");return st;}st=T->PatchWinload(Mapped);Print(!EFI_ERROR(st)?L"[real] PASS: BlLdrLoadImage export found in winload.efi\r\n":L"[real] FAIL: BlLdrLoadImage export not found\r\n");return st;}
