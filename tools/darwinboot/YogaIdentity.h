// SPDX-License-Identifier: BSD-2-Clause-Patent
// Boot identity for the V3 ADT of tools/pack-stage1-esp.py: EFI\UniXNU\Identity.bin (DRID v2, tools/set-yoga-identity.ps1)
// fills fixed slots in place, so the tree keeps its size and every offset DarwinBoot recorded.
#ifndef YOGA_IDENTITY_H_
#define YOGA_IDENTITY_H_

#define YOGA_IDENTITY_BYTES  64
#define YOGA_NVRAM_BANK      0x10000

typedef enum { YogaEcid, YogaNvram, YogaMac, YogaSerial, YogaMlb, YogaSlotCount } YOGA_SLOT;

// Property records: a 32-byte name, a 32-bit length and the value.
typedef struct {
  UINT8  *Record[YogaSlotCount];
} YOGA_IDENTITY_SLOTS;

typedef struct {
  CONST CHAR8  *Name;
  CONST CHAR8  *Published;
  UINT32       Length;
  BOOLEAN      Chosen;
  UINT8        FileOffset;
  UINT8        FileBytes;
} YOGA_SLOT_SPEC;

STATIC CONST YOGA_SLOT_SPEC  mYogaSlots[YogaSlotCount] = {
  { "unique-chip-id",       NULL,                8,               TRUE,  8,  8  },
  { "nvram-proxy-data",     NULL,                YOGA_NVRAM_BANK, TRUE,  0,  0  },
  { "yoga-identity-mac",    "mac-address-wifi0", 6,               TRUE,  16, 6  },
  { "yoga-identity-serial", "serial-number",     11,              FALSE, 28, 10 },
  { "yoga-identity-mlb",    "mlb-serial-number", 18,              FALSE, 38, 17 },
};

STATIC
BOOLEAN
YogaIdentityName (CONST UINT8 *Record, CONST CHAR8 *Name)
{
  UINTN  Index;

  for (Index = 0; Name[Index] != 0; Index++) {
    if (Record[Index] != (UINT8)Name[Index]) { return FALSE; }
  }
  return Record[Index] == 0;
}

STATIC
BOOLEAN
YogaIdentityFilled (CONST UINT8 *Data, UINTN Size, UINT8 Value)
{
  UINTN  Index;

  for (Index = 0; Index < Size; Index++) {
    if (Data[Index] != Value) { return FALSE; }
  }
  return TRUE;
}

STATIC
BOOLEAN
YogaIdentityToken (CONST UINT8 *Data, UINTN Size)
{
  UINTN  Index;

  for (Index = 0; Index < Size; Index++) {
    if (!(((Data[Index] >= '0') && (Data[Index] <= '9')) || ((Data[Index] >= 'A') && (Data[Index] <= 'Z')))) { return FALSE; }
  }
  return TRUE;
}

// IEEE 802.3 CRC-32, as zlib.crc32.
STATIC
UINT32
YogaIdentityCrc32 (CONST UINT8 *Data, UINTN Size)
{
  UINT32  Crc;
  UINTN   Index;
  UINTN   Bit;

  Crc = MAX_UINT32;
  for (Index = 0; Index < Size; Index++) {
    Crc ^= Data[Index];
    for (Bit = 0; Bit < 8; Bit++) {
      Crc = (Crc >> 1) ^ ((Crc & 1) ? 0xEDB88320U : 0);
    }
  }
  return ~Crc;
}

STATIC
BOOLEAN
YogaIdentityNode (UINT8 *Tree, UINTN Size, UINTN *Offset, UINTN Depth, UINT8 **Found, BOOLEAN *Bad)
{
  UINT32   Properties;
  UINT32   Children;
  UINT32   Length;
  UINT32   Index;
  UINTN    Start;
  UINTN    End;
  UINTN    Slot;
  UINT8    *Record;
  BOOLEAN  Chosen;

  if ((Depth > 64) || (Size - *Offset < 8)) { return FALSE; }
  Properties = ReadUnaligned32 ((CONST UINT32 *)(Tree + *Offset));
  Children = ReadUnaligned32 ((CONST UINT32 *)(Tree + *Offset + 4));
  *Offset += 8;
  Start = *Offset;
  Length = 0;
  Chosen = FALSE;
  for (Index = 0; Index < Properties; Index++) {
    if (Size - *Offset < 36) { return FALSE; }
    Record = Tree + *Offset;
    Length = ReadUnaligned32 ((CONST UINT32 *)(Record + 32)) & 0x7fffffff;
    if (Length > Size - *Offset - 36) { return FALSE; }
    Chosen |= (Depth == 1) && YogaIdentityName (Record, "name") && (Length == 7) && (CompareMem (Record + 36, "chosen", 7) == 0);
    *Offset += 36 + Length;
    if (ALIGN_VALUE (*Offset, 4) > Size) { return FALSE; }
    *Offset = ALIGN_VALUE (*Offset, 4);
  }
  End = *Offset;
  for (*Offset = Start; *Offset < End; *Offset = ALIGN_VALUE (*Offset + 36 + Length, 4)) {
    Record = Tree + *Offset;
    Length = ReadUnaligned32 ((CONST UINT32 *)(Record + 32)) & 0x7fffffff;
    for (Slot = 0; Slot < YogaSlotCount; Slot++) {
      if (!YogaIdentityName (Record, mYogaSlots[Slot].Name)) { continue; }
      if ((mYogaSlots[Slot].Published == NULL) && !Chosen) { break; }
      if ((Found[Slot] != NULL) || (Length != mYogaSlots[Slot].Length) ||
          (mYogaSlots[Slot].Chosen ? !Chosen : (Depth != 0))) { *Bad = TRUE; }
      Found[Slot] = Record;
    }
  }
  if (Children > (Size - *Offset) / 8) { return FALSE; }
  for (Index = 0; Index < Children; Index++) {
    if (!YogaIdentityNode (Tree, Size, Offset, Depth + 1, Found, Bad)) { return FALSE; }
  }
  return TRUE;
}

// NULL when the tree carries every slot once; "none" when it carries no identity slot (the default ADT).
STATIC
CONST CHAR8 *
YogaIdentitySlots (UINT8 *Tree, UINTN TreeSize, YOGA_IDENTITY_SLOTS *Slots)
{
  UINTN    Offset;
  UINTN    Slot;
  BOOLEAN  Bad;

  ZeroMem (Slots, sizeof (*Slots));
  Offset = 0;
  Bad = FALSE;
  if (!YogaIdentityNode (Tree, TreeSize, &Offset, 0, Slots->Record, &Bad) || (Offset != TreeSize)) {
    ZeroMem (Slots, sizeof (*Slots));
    return "layout";
  }
  if ((Slots->Record[YogaMac] == NULL) && (Slots->Record[YogaSerial] == NULL) && (Slots->Record[YogaMlb] == NULL)) {
    ZeroMem (Slots, sizeof (*Slots));
    return "none";
  }
  for (Slot = 0; Slot < YogaSlotCount; Slot++) {
    if (Slots->Record[Slot] == NULL) { Bad = TRUE; }
  }
  if (Bad) {
    ZeroMem (Slots, sizeof (*Slots));
    return "layout";
  }
  return NULL;
}

// One IONVRAMV3Handler variable record under the Apple platform-identity GUID 4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14.
STATIC
UINTN
YogaIdentityVariable (UINT8 *Record, CONST CHAR8 *Name, CONST UINT8 *Data, UINT32 Size)
{
  STATIC CONST UINT8  Guid[16] = {
    0x4D, 0x1E, 0xDE, 0x05, 0x38, 0xC7, 0x4A, 0x6A, 0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x8C, 0x14
  };

  ZeroMem (Record, 36);
  WriteUnaligned32 ((UINT32 *)Record, 0x7F55AA);  // VARIABLE_DATA 0x55AA, VAR_ADDED
  WriteUnaligned32 ((UINT32 *)(Record + 8), 4);
  WriteUnaligned32 ((UINT32 *)(Record + 12), Size);
  CopyMem (Record + 16, Guid, sizeof (Guid));
  WriteUnaligned32 ((UINT32 *)(Record + 32), YogaIdentityCrc32 (Data, Size));
  CopyMem (Record + 36, Name, 4);
  CopyMem (Record + 40, Data, Size);
  return 40 + Size;
}

// "applied", or why the tree was left unchanged.
STATIC
CONST CHAR8 *
YogaIdentityApply (CONST YOGA_IDENTITY_SLOTS *Slots, CONST UINT8 *File, UINTN FileSize)
{
  UINT8   Variables[103];
  UINTN   Used;
  UINT8   *Bank;
  UINT8   *Record;
  UINT32  System;
  UINTN   Slot;
  UINTN   Index;

  if ((File == NULL) || (FileSize != YOGA_IDENTITY_BYTES)) { return "size"; }
  if ((CompareMem (File, "DRID\x02\0\0\0", 8) != 0) || !YogaIdentityFilled (File + 22, 6, 0) ||
      !YogaIdentityFilled (File + 55, 5, 0)) { return "format"; }
  if (YogaIdentityCrc32 (File, 60) != ReadUnaligned32 ((CONST UINT32 *)(File + 60))) { return "crc"; }
  if (YogaIdentityFilled (File + 8, 8, 0)) { return "ecid"; }
  if ((File[16] & 1) || YogaIdentityFilled (File + 16, 6, 0)) { return "mac"; }
  if (!YogaIdentityToken (File + 28, 10)) { return "serial"; }
  if (!YogaIdentityToken (File + 38, 17)) { return "mlb"; }
  Bank = Slots->Record[YogaNvram] + 36;
  System = ReadUnaligned32 ((CONST UINT32 *)(Bank + 16));
  if ((ReadUnaligned32 ((CONST UINT32 *)Bank) != 0x4E565633) || (ReadUnaligned32 ((CONST UINT32 *)(Bank + 4)) != YOGA_NVRAM_BANK) ||
      (Bank[14] != 1) || (System >= YOGA_NVRAM_BANK - 24) ||
      (ReadUnaligned32 ((CONST UINT32 *)(Bank + 20)) != YOGA_NVRAM_BANK - System) ||
      !YogaIdentityFilled (Bank + 24, YOGA_NVRAM_BANK - 24, 0xFF)) { return "nvram"; }

  Used = YogaIdentityVariable (Variables, "MLB", File + 38, 17);
  Used += YogaIdentityVariable (Variables + Used, "ROM", File + 16, 6);
  CopyMem (Bank + 24, Variables, Used);
  for (Slot = 0; Slot < YogaSlotCount; Slot++) {
    if (mYogaSlots[Slot].FileBytes == 0) { continue; }
    Record = Slots->Record[Slot];
    ZeroMem (Record + 36, mYogaSlots[Slot].Length);
    CopyMem (Record + 36, File + mYogaSlots[Slot].FileOffset, mYogaSlots[Slot].FileBytes);
    if (mYogaSlots[Slot].Published != NULL) {
      ZeroMem (Record, 32);
      for (Index = 0; mYogaSlots[Slot].Published[Index] != 0; Index++) { Record[Index] = (UINT8)mYogaSlots[Slot].Published[Index]; }
    }
  }
  return "applied";
}

#endif
