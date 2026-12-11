// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host test of YogaIdentity.h with synthetic identities:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I tools/darwinboot -o identity-host tools/tests/identity-host.c
//   ./identity-host [kernel.macho.adt kernel.macho.v3.adt applied.adt]
// With paths it also requires the packaged default ADT to carry no slots, and applies the test identity to the packaged
// V3 ADT for tools/darwinboot/check-v3-adt.py --applied.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef char      CHAR8;
typedef uint8_t   UINT8;
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef size_t    UINTN;
typedef uint8_t   BOOLEAN;
typedef void      VOID;
#define CONST                       const
#define STATIC                      static
#define TRUE                        1
#define FALSE                       0
#define MAX_UINT32                  UINT32_MAX
#define ALIGN_VALUE(Value, Align)   (((Value) + ((Align) - 1)) & ~(UINTN)((Align) - 1))
#define CopyMem(Dst, Src, Size)     memmove ((Dst), (Src), (Size))
#define ZeroMem(Dst, Size)          memset ((Dst), 0, (Size))
#define CompareMem(A, B, Size)      memcmp ((A), (B), (Size))
STATIC UINT32 ReadUnaligned32 (CONST VOID *P) { UINT32 V; memcpy (&V, P, 4); return V; }
STATIC UINT32 WriteUnaligned32 (VOID *P, UINT32 V) { memcpy (P, &V, 4); return V; }

#include "YogaIdentity.h"

enum { Valid, EcidAtRoot, NoSlots, MissingMlb, DuplicateSerial, WrongLength, MacAtRoot, Modes };

STATIC UINT8   Tree[0x20000];
STATIC UINT8   Expected[sizeof (Tree)];
STATIC UINTN   TreeSize;
STATIC UINT8   *Built[YogaSlotCount];

STATIC VOID
Check (int Condition, CONST CHAR8 *Case)
{
  if (!Condition) {
    fprintf (stderr, "FAIL %s\n", Case);
    exit (1);
  }
}

STATIC VOID
Put32 (UINT8 *Data, UINT32 Value)
{
  memcpy (Data, &Value, 4);
}

// Table-driven, independent of YogaIdentityCrc32.
STATIC UINT32
Crc32 (CONST UINT8 *Data, UINTN Size)
{
  UINT32  Table[256];
  UINT32  Crc;
  UINTN   Index;

  for (Index = 0; Index < 256; Index++) {
    Crc = (UINT32)Index;
    for (int Bit = 0; Bit < 8; Bit++) { Crc = (Crc & 1) ? (Crc >> 1) ^ 0xEDB88320U : Crc >> 1; }
    Table[Index] = Crc;
  }
  Crc = UINT32_MAX;
  for (Index = 0; Index < Size; Index++) { Crc = Table[(Crc ^ Data[Index]) & 0xFF] ^ (Crc >> 8); }
  return ~Crc;
}

STATIC VOID
Seal (UINT8 *File)
{
  Put32 (File + 60, Crc32 (File, 60));
}

STATIC VOID
MakeFile (UINT8 *File)
{
  memset (File, 0, 64);
  memcpy (File, "DRID\x02", 5);
  memcpy (File + 8, "\x81\x22\x33\x44\x55\x66\x77\x12", 8);
  memcpy (File + 16, "\x02\x11\x22\x33\x44\x55", 6);
  memcpy (File + 28, "TESTSERIAL", 10);
  memcpy (File + 38, "TESTMLB0123456789", 17);
  Seal (File);
}

STATIC UINT8 *
Property (CONST CHAR8 *Name, CONST VOID *Data, UINT32 Size)
{
  UINT8  *Record = Tree + TreeSize;

  memset (Record, 0, 36 + ALIGN_VALUE (Size, 4));
  memcpy (Record, Name, strlen (Name));
  Put32 (Record + 32, Size);
  if (Data != NULL) { memcpy (Record + 36, Data, Size); }
  TreeSize += 36 + ALIGN_VALUE (Size, 4);
  return Record;
}

STATIC VOID
Node (UINT32 Properties, UINT32 Children)
{
  Put32 (Tree + TreeSize, Properties);
  Put32 (Tree + TreeSize + 4, Children);
  TreeSize += 8;
}

STATIC VOID
MakeTree (int Mode)
{
  UINT8  *Bank;

  TreeSize = 0;
  memset (Tree, 0, sizeof (Tree));
  memset (Built, 0, sizeof (Built));
  Node (Mode == NoSlots ? 2 : (Mode == MissingMlb ? 4 : (Mode == DuplicateSerial || Mode == MacAtRoot ? 8 : (Mode == EcidAtRoot ? 7 : 6))), 1);
  Property ("name", "device-tree", 12);
  if (Mode == EcidAtRoot) { Property ("unique-chip-id", "\x01\x02\x03\x04\x05\x06\x07\x08", 8); }
  Property ("model", "Mac17,13", 9);
  if (Mode != NoSlots) {
    Built[YogaSerial] = Property ("yoga-identity-serial", NULL, Mode == WrongLength ? 10 : 11);
    Property ("after-serial", "\x19\xA5\x73", 3);
    if (Mode != MissingMlb) {
      Built[YogaMlb] = Property ("yoga-identity-mlb", NULL, 18);
      Property ("after-mlb", "\x19\xA5\x73", 3);
    }
    if (Mode == DuplicateSerial) {
      Property ("yoga-identity-serial", NULL, 11);
      Property ("after-duplicate", "\x19", 1);
    }
    if (Mode == MacAtRoot) {
      Property ("yoga-identity-mac", NULL, 6);
      Property ("after-mac", "\x19", 1);
    }
  }
  Node (Mode == NoSlots ? 3 : (Mode == MacAtRoot ? 4 : 6), 0);
  Property ("name", "chosen", 7);
  Built[YogaEcid] = Property ("unique-chip-id", "\x88\x77\x66\x55\x44\x33\x22\x11", 8);
  if (Mode == NoSlots) {
    Property ("nvram-proxy-data", NULL, 8192);
    return;
  }
  Built[YogaNvram] = Property ("nvram-proxy-data", NULL, YOGA_NVRAM_BANK);
  Bank = Built[YogaNvram] + 36;
  memset (Bank + 24, 0xFF, YOGA_NVRAM_BANK - 24);
  Put32 (Bank, 0x4E565633);
  Put32 (Bank + 4, YOGA_NVRAM_BANK);
  Put32 (Bank + 8, 1);
  Bank[14] = 1;
  Put32 (Bank + 16, 0x4000);
  Put32 (Bank + 20, 0xC000);
  Property ("after-nvram", "\x42\x42", 2);
  if (Mode != NoSlots && Mode != MacAtRoot) {
    Built[YogaMac] = Property ("yoga-identity-mac", NULL, 6);
    Property ("after-mac", "\x19", 1);
  }
}

STATIC CONST CHAR8 *
Slots (YOGA_IDENTITY_SLOTS *Found)
{
  return YogaIdentitySlots (Tree, TreeSize, Found);
}

STATIC VOID
Reject (CONST UINT8 *File, UINTN Size, CONST CHAR8 *Reason, CONST CHAR8 *Case)
{
  YOGA_IDENTITY_SLOTS  Found;
  CONST CHAR8          *Result;

  Check (Slots (&Found) == NULL, Case);
  memcpy (Expected, Tree, TreeSize);
  Result = YogaIdentityApply (&Found, File, Size);
  Check ((Reason != NULL) ? (strcmp (Result, Reason) == 0) : (strcmp (Result, "applied") != 0), Case);
  Check (memcmp (Tree, Expected, TreeSize) == 0, Case);
}

STATIC VOID
ExpectVariable (UINT8 *Record, CONST CHAR8 *Name, CONST UINT8 *Data, UINT32 Size)
{
  memcpy (Record, "\xAA\x55\x7F\0\0\0\0\0\x04\0\0\0", 12);
  Put32 (Record + 12, Size);
  memcpy (Record + 16, "\x4D\x1E\xDE\x05\x38\xC7\x4A\x6A\x9C\xC6\x4B\xCC\xA8\xB3\x8C\x14", 16);
  Put32 (Record + 32, Crc32 (Data, Size));
  memcpy (Record + 36, Name, 4);
  memcpy (Record + 40, Data, Size);
}

STATIC VOID
ExpectSlot (YOGA_SLOT Slot, CONST CHAR8 *Name, CONST UINT8 *Value, UINTN Size)
{
  UINT8  *Record = Expected + (Built[Slot] - Tree);

  memset (Record, 0, 32);
  memcpy (Record, Name, strlen (Name));
  memcpy (Record + 36, Value, Size);
}

STATIC VOID
ReadTree (CONST CHAR8 *Path)
{
  FILE  *Stream;

  Stream = fopen (Path, "rb");
  Check (Stream != NULL, "adt-read");
  TreeSize = fread (Tree, 1, sizeof (Tree), Stream);
  Check (!ferror (Stream) && (fgetc (Stream) == EOF), "adt-read");
  fclose (Stream);
}

STATIC VOID
ApplyFile (CONST CHAR8 *Default, CONST CHAR8 *Input, CONST CHAR8 *Output, CONST UINT8 *File)
{
  YOGA_IDENTITY_SLOTS  Found;
  FILE                 *Stream;

  ReadTree (Default);
  Check (strcmp (Slots (&Found), "none") == 0, "packaged-default-adt-none");
  ReadTree (Input);
  Check (Slots (&Found) == NULL, "adt-slots");
  Check (strcmp (YogaIdentityApply (&Found, File, 64), "applied") == 0, "adt-apply");
  Stream = fopen (Output, "wb");
  Check (Stream != NULL && fwrite (Tree, 1, TreeSize, Stream) == TreeSize && fclose (Stream) == 0, "adt-write");
  puts ("packaged-adt-applied");
}

int
main (int Argc, char **Argv)
{
  YOGA_IDENTITY_SLOTS  Found;
  UINT8                File[64];
  UINT8                Bad[64];
  int                  Index;

  Check (Argc == 1 || Argc == 4, "usage: identity-host [default.adt v3.adt applied.adt]");
  Check (YogaIdentityCrc32 ((CONST UINT8 *)"123456789", 9) == 0xCBF43926U && Crc32 ((CONST UINT8 *)"123456789", 9) == 0xCBF43926U,
         "crc-vector");
  MakeFile (File);

  MakeTree (Valid);
  Check (Slots (&Found) == NULL && memcmp (Found.Record, Built, sizeof (Built)) == 0, "valid-slots");
  memcpy (Expected, Tree, TreeSize);
  ExpectVariable (Expected + (Built[YogaNvram] - Tree) + 36 + 24, "MLB", File + 38, 17);
  ExpectVariable (Expected + (Built[YogaNvram] - Tree) + 36 + 24 + 57, "ROM", File + 16, 6);
  memcpy (Expected + (Built[YogaEcid] - Tree) + 36, File + 8, 8);
  ExpectSlot (YogaMac, "mac-address-wifi0", File + 16, 6);
  ExpectSlot (YogaSerial, "serial-number", File + 28, 10);
  ExpectSlot (YogaMlb, "mlb-serial-number", File + 38, 17);
  Check (strcmp (YogaIdentityApply (&Found, File, 64), "applied") == 0, "valid-applied");
  Check (memcmp (Tree, Expected, TreeSize) == 0, "valid-byte-exact");
  Check (strcmp (Slots (&Found), "none") == 0, "applied-tree-has-no-slots");
  puts ("valid-byte-exact");

  MakeTree (EcidAtRoot);
  Check (Slots (&Found) == NULL && memcmp (Found.Record, Built, sizeof (Built)) == 0, "ecid-outside-chosen-ignored");
  MakeTree (NoSlots);
  Check (strcmp (Slots (&Found), "none") == 0, "no-slots");
  for (Index = MissingMlb; Index < Modes; Index++) {
    MakeTree (Index);
    Check (strcmp (Slots (&Found), "layout") == 0 && Found.Record[YogaEcid] == NULL, "slot-layout");
  }
  MakeTree (Valid);
  Check (strcmp (YogaIdentitySlots (Tree, TreeSize - 4, &Found), "layout") == 0, "truncated-tree");
  MakeTree (NoSlots);
  Check (strcmp (YogaIdentitySlots (Tree, TreeSize - 4, &Found), "layout") == 0, "truncated-tree-without-slots");
  puts ("slot-layouts");

  MakeTree (Valid);
  Reject (File, 63, "size", "size-short");
  Reject (File, 0, "size", "size-empty");
  memcpy (Bad, File, 64); Bad[6] = 1; Seal (Bad);
  Reject (Bad, 64, "format", "format-reserved");
  memcpy (Bad, File, 64); Bad[4] = 1; Seal (Bad);
  Reject (Bad, 64, "format", "format-version");
  memcpy (Bad, File, 64); Bad[60] ^= 1;
  Reject (Bad, 64, "crc", "crc");
  memcpy (Bad, File, 64); memset (Bad + 8, 0, 8); Seal (Bad);
  Reject (Bad, 64, "ecid", "ecid-zero");
  memcpy (Bad, File, 64); Bad[16] |= 1; Seal (Bad);
  Reject (Bad, 64, "mac", "mac-multicast");
  memset (Bad + 16, 0, 6); Seal (Bad);
  Reject (Bad, 64, "mac", "mac-zero");
  memcpy (Bad, File, 64); Bad[28] = 'a'; Seal (Bad);
  Reject (Bad, 64, "serial", "serial-lowercase");
  memcpy (Bad, File, 64); Bad[54] = '-'; Seal (Bad);
  Reject (Bad, 64, "mlb", "mlb-punctuation");
  for (Index = 0; Index < 64; Index++) {
    memcpy (Bad, File, 64);
    Bad[Index] ^= 0x40;
    Reject (Bad, 64, NULL, "byte-flip");
  }
  puts ("file-rejections");

  MakeTree (Valid);
  Built[YogaNvram][36 + 24] = 0;
  Reject (File, 64, "nvram", "nonempty-bank");
  MakeTree (Valid);
  Put32 (Built[YogaNvram] + 36 + 20, 0xB000);
  Reject (File, 64, "nvram", "bank-split");
  MakeTree (Valid);
  Put32 (Built[YogaNvram] + 36 + 16, YOGA_NVRAM_BANK - 16);
  Put32 (Built[YogaNvram] + 36 + 20, 16);
  Reject (File, 64, "nvram", "bank-common-too-small");
  MakeTree (Valid);
  Built[YogaNvram][36 + 14] = 2;
  Reject (File, 64, "nvram", "bank-version");
  puts ("bank-rejections");

  if (Argc == 4) { ApplyFile (Argv[1], Argv[2], Argv[3], File); }
  return 0;
}
