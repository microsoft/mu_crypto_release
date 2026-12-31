/** @file
  DXE Entry Point for OneCryptoBin.

  OneCryptoBinDxe is a self-contained DXE driver: it supplies the OneCrypto
  dependencies from DXE services, initializes the crypto protocol in place, and
  installs gOneCryptoProtocolGuid directly. No separate DXE loader is required.

  Copyright (C) Microsoft Corporation
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OneCrypto.h>
#include <Protocol/Rng.h>

#include "OneCryptoBin.h"

//
// The dependency table and protocol must persist for as long as crypto is used.
//
STATIC ONE_CRYPTO_DEPENDENCIES  mOneCryptoDepends;
STATIC EFI_RNG_PROTOCOL         *mRngProtocol = NULL;

/**
  Allocate boot services pool memory for the crypto library.

  @param[in] AllocationSize  Number of bytes to allocate.

  @return Pointer to the allocated buffer, or NULL on failure.
**/
STATIC
VOID *
EFIAPI
OneCryptoBinDxeAllocatePool (
  IN UINTN  AllocationSize
  )
{
  VOID  *Buffer;

  if (EFI_ERROR (gBS->AllocatePool (EfiBootServicesData, AllocationSize, &Buffer))) {
    return NULL;
  }

  return Buffer;
}

/**
  Free pool memory allocated by OneCryptoBinDxeAllocatePool.

  @param[in] Buffer  Buffer to free.
**/
STATIC
VOID
EFIAPI
OneCryptoBinDxeFreePool (
  IN VOID  *Buffer
  )
{
  if (Buffer != NULL) {
    gBS->FreePool (Buffer);
  }
}

/**
  Get a 64-bit random number from EFI_RNG_PROTOCOL.

  @param[out] Rand  Receives the random number.

  @retval TRUE   A random number was generated.
  @retval FALSE  Generation failed.
**/
STATIC
BOOLEAN
EFIAPI
OneCryptoBinDxeGetRandomNumber64 (
  OUT UINT64  *Rand
  )
{
  if (Rand == NULL) {
    return FALSE;
  }

  return !EFI_ERROR (mRngProtocol->GetRNG (mRngProtocol, NULL, sizeof (UINT64), (UINT8 *)Rand));
}

/**
  DXE Entry Point for the OneCrypto DXE Driver.

  @param[in] ImageHandle      The firmware allocated handle for the EFI image.
  @param[in] SystemTable      A pointer to the EFI System Table.

  @retval EFI_SUCCESS          The OneCrypto protocol was installed.
  @retval EFI_OUT_OF_RESOURCES Failed to allocate memory.
  @retval other                Error locating EFI_RNG_PROTOCOL, or returned by
                               crypto initialization or protocol installation.
**/
EFI_STATUS
EFIAPI
DxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  Handle;
  VOID        *Crypto;
  UINT32      CryptoSize;

  //
  // Guaranteed present by the [Depex].
  //
  Status = gBS->LocateProtocol (&gEfiRngProtocolGuid, NULL, (VOID **)&mRngProtocol);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mOneCryptoDepends.Major        = ONE_CRYPTO_DEPENDENCIES_VERSION_MAJOR;
  mOneCryptoDepends.Minor        = ONE_CRYPTO_DEPENDENCIES_VERSION_MINOR;
  mOneCryptoDepends.Reserved     = 0;
  mOneCryptoDepends.AllocatePool = OneCryptoBinDxeAllocatePool;
  mOneCryptoDepends.FreePool     = OneCryptoBinDxeFreePool;
  //
  // This module links the platform DebugLib directly, so the table uses it too.
  //
  mOneCryptoDepends.DebugPrint        = DebugPrint;
  mOneCryptoDepends.GetTime           = SystemTable->RuntimeServices->GetTime;
  mOneCryptoDepends.GetRandomNumber64 = OneCryptoBinDxeGetRandomNumber64;
  //
  // Only HTTP / QUIC / CMP sleep, none of which are used by UEFI firmware.
  //
  mOneCryptoDepends.MicroSecondDelay = gBS->Stall;

  CryptoSize = 0;
  Status     = NoSetupCryptoEntry (&mOneCryptoDepends, NULL, &CryptoSize);
  if ((Status != EFI_BUFFER_TOO_SMALL) || (CryptoSize == 0)) {
    return EFI_UNSUPPORTED;
  }

  Crypto = OneCryptoBinDxeAllocatePool (CryptoSize);
  if (Crypto == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  //
  // Use NoSetupCryptoEntry because DxeEntry is called by the standard UEFI loader,
  // which has already executed library constructors (including BaseCryptInit).
  //
  Status = NoSetupCryptoEntry (&mOneCryptoDepends, &Crypto, &CryptoSize);
  if (EFI_ERROR (Status)) {
    OneCryptoBinDxeFreePool (Crypto);
    return Status;
  }

  Handle = NULL;
  Status = gBS->InstallProtocolInterface (
                  &Handle,
                  &gOneCryptoProtocolGuid,
                  EFI_NATIVE_INTERFACE,
                  Crypto
                  );
  if (EFI_ERROR (Status)) {
    OneCryptoBinDxeFreePool (Crypto);
  }

  return Status;
}
