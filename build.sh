#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
CC=${CC:-clang}
LD=${LD:-lld-link}
CFLAGS="-target x86_64-pc-win32-coff -ffreestanding -fno-builtin -fno-stack-protector -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -mno-avx -mgeneral-regs-only -Os"
mkdir -p out

echo "[1/2] hvix64patch.efi"
$CC $CFLAGS -c src/hvix64patch.c -o out/hvix64patch.obj
$LD /subsystem:efi_boot_service_driver /entry:DriverEntry /nodefaultlib /Brepro \
    /out:out/hvix64patch.efi out/hvix64patch.obj

echo "[2/2] hvix64loader.efi"
$CC $CFLAGS -c src/loader.c -o out/loader.obj
$LD /subsystem:efi_application /entry:UefiMain /nodefaultlib /Brepro \
    /out:out/hvix64loader.efi out/loader.obj

echo "done:"
ls -l out/hvix64patch.efi out/hvix64loader.efi
