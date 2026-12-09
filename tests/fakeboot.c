#include "efi_min.h"
static void* memset(void* dst, int c, UINTN n){ UINT8* d=(UINT8*)dst; while(n--) *d++=(UINT8)c; return dst; }
EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable) {
  CHAR16 msg[] = L"[fakebootmgfw] boot manager entry reached\r\n";
  SystemTable->ConOut->OutputString(SystemTable->ConOut, msg);
  return EFI_SUCCESS;
}
