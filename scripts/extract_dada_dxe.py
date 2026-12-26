#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
"""Extract and declaratively patch Qualcomm DXE drivers and firmware assets for Xiaomi 15 (dada).

This tool extracts UEFI DXE drivers (.efi + .depex), FREEFORM RawFiles, and kernel DTB
from a user-supplied local Xiaomi 15 (dada / O3) stock Fastboot ROM directory, applies
architecture-level declarative AArch64 binary patches (with dynamic branch/trampoline
encoding and PE .reloc collision checks), generates EDK2 inclusion files (DXE.dsc.inc,
DXE.inc, APRIORI.inc), and emits a compliance & feasibility audit report against
CONTRIBUTING.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Callable

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import device_config  # noqa: E402

FTYPES = {
    0x01: "RAW",
    0x02: "FREEFORM",
    0x03: "SEC",
    0x04: "PEI_CORE",
    0x05: "DXE_CORE",
    0x06: "PEIM",
    0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER",
    0x09: "APPLICATION",
    0x0A: "MM",
    0x0B: "FV_IMAGE",
    0xF0: "PAD",
}

LZMA_CUSTOM_DECOMPRESS_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
APRIORI_DXE_GUID = "fc510ee7-ffdc-11d4-bd41-0080c73c8881"
ACPI_TABLES_FFS_GUID = "7e374e25-8e01-4fee-87f2-390c23c606cd"
FONTDXE_FILE_GUID = "ed15ffd5-bc96-4107-9118-95366600188e"
EXFG_PROTOCOL_GUID = "0a6063f5-8fea-4c48-9143-911c2a8e7eb6"
SCHED_INTF_GUID = "8ec2bd8d-56d7-49ef-8796-631778f8ebf8"
SEC_DTB_GUID = "3a06e1e8-61f6-11eb-bbed-4b476e2ff6a7"

# Standard Qualcomm + Xiaomi DXE mapping: (canonical_driver_name, FILE_GUID, UI_aliases, relative_inf_path)
DADA_QCOM_DXE_SPECS: list[tuple[str, str, tuple[str, ...], str]] = [
    ("EnvDxe", "90a49afd-422f-08ae-9611-e788d3804845", ("EnvDxeEnhanced", "EnvDxe"), "QcomPkg/Drivers/EnvDxe/EnvDxe.inf"),
    ("ParserDxe", "4a568b8a-4d9d-4984-9c75-cee33698e451", ("ParserDxe",), "QcomPkg/Drivers/ParserDxe/ParserDxe.inf"),
    ("SerialPortDxe", "84cc57f6-38be-4acf-9752-73d1e23f793f", ("SerialPortDxe",), "QcomPkg/Drivers/SerialPortDxe/SerialPortDxe.inf"),
    ("VerifiedBootDxe", "fd975fb5-92c3-40b3-b05c-9c434326ab64", ("VerifiedBootDxe",), "QcomPkg/Drivers/VerifiedBootDxe/VerifiedBootDxe.inf"),
    ("PsStateDxe", "92bdcb29-d427-400e-847d-37345fc1d5f0", ("PsStateDxe",), "QcomPkg/Drivers/PsStateDxe/PsStateDxe.inf"),
    ("EmbeddedMonotonicCounter", "37795ba0-e1cf-4ed5-bd8b-16df6bcb1e1a", ("EmbeddedMonotonicCounter",), "QcomPkg/Drivers/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf"),
    ("ResetRuntimeDxe", "3ae17db7-3cc5-4b89-9304-9549211057ef", ("ResetRuntimeDxe",), "QcomPkg/Drivers/ResetRuntimeDxe/ResetRuntimeDxe.inf"),
    ("FontDxe", FONTDXE_FILE_GUID, ("FontDxe",), "QcomPkg/Drivers/FontDxe/FontDxe.inf"),
    ("ChipInfoDxe", "10e193df-9966-44e7-b17c-59dd831e20fc", ("ChipInfo", "ChipInfoDxe"), "QcomPkg/Drivers/ChipInfoDxe/ChipInfoDxe.inf"),
    ("IPCCDxe", "42031f68-1f0b-429b-93f1-0eb0cf89ddbf", ("IPCCDxe",), "QcomPkg/Drivers/IPCCDxe/IPCCDxe.inf"),
    ("SPMIDxe", "2a7b4bef-80cd-49e1-b473-374ba4d673fc", ("SPMI", "SPMIDxe"), "QcomPkg/Drivers/SPMIDxe/SPMIDxe.inf"),
    ("PlatformInfoDxe", "b105211b-bbbd-4add-a3b0-d1cf4a52154c", ("PlatformInfoDxeDriver", "PlatformInfoDxe"), "QcomPkg/Drivers/PlatformInfoDxe/PlatformInfoDxe.inf"),
    ("DALSYSDxe", "8e9bd160-b184-11df-94e2-0800200c9a66", ("DALSys", "DALSYSDxe"), "QcomPkg/Drivers/DALSYSDxe/DALSYSDxe.inf"),
    ("HALIOMMUDxe", "9a00771f-36d4-4dd5-8916-c48ed9b16b86", ("HALIOMMU", "HALIOMMUDxe"), "QcomPkg/Drivers/HALIOMMUDxe/HALIOMMUDxe.inf"),
    ("HWIODxe", "af9763a2-033b-4109-8e17-56a98d380c92", ("HWIODxeDriver", "HWIODxe"), "QcomPkg/Drivers/HWIODxe/HWIODxe.inf"),
    ("I2CDxe", "04de8591-d2b3-4077-bbbe-b12070094eb6", ("I2C", "I2CDxe"), "QcomPkg/Drivers/I2CDxe/I2CDxe.inf"),
    ("TLMMDxe", "8681cc5a-0df6-441e-b4b8-e915c538f067", ("DALTLMM", "TLMMDxe"), "QcomPkg/Drivers/TLMMDxe/TLMMDxe.inf"),
    ("CmdDbDxe", "aba01ff8-2ccb-4e12-8b2e-cd3f4a742993", ("CmdDbDxe",), "QcomPkg/Drivers/CmdDbDxe/CmdDbDxe.inf"),
    ("PwrUtilsDxe", "0401b830-bff9-44a2-a5f6-95734a33c017", ("PwrUtilsDxe",), "QcomPkg/Drivers/PwrUtilsDxe/PwrUtilsDxe.inf"),
    ("RpmhDxe", "cb29f4d1-7f37-4692-a416-93e82e219766", ("RpmhDxe",), "QcomPkg/Drivers/RpmhDxe/RpmhDxe.inf"),
    ("NpaDxe", "cb29f4d1-7f37-4692-a416-93e82e219711", ("NpaDxe",), "QcomPkg/Drivers/NpaDxe/NpaDxe.inf"),
    ("ULogDxe", "e43128a8-8692-42b6-8afa-676158578d18", ("ULogDxe",), "QcomPkg/Drivers/ULogDxe/ULogDxe.inf"),
    ("VcsDxe", "8bd3b475-401a-4b0b-9315-edee61a1eae5", ("VcsDxe",), "QcomPkg/Drivers/VcsDxe/VcsDxe.inf"),
    ("ICBDxe", "5824f9de-17d2-4b1f-a5fe-5eb77fa53093", ("ICBDxe",), "QcomPkg/Drivers/ICBDxe/ICBDxe.inf"),
    ("SmemDxe", "f541d663-4a48-40aa-aabf-ff158ccae34c", ("SmemDxe",), "QcomPkg/Drivers/SmemDxe/SmemDxe.inf"),
    ("ButtonsDxe", "5bd181db-0487-4f1a-ae73-820e165611b3", ("ButtonsDxe",), "QcomPkg/Drivers/ButtonsDxe/ButtonsDxe.inf"),
    ("RmVmDxe", "1d9cc582-7a90-4109-835b-0cb05b6762e1", ("RmVmDxe",), "QcomPkg/Drivers/RmVmDxe/RmVmDxe.inf"),
    ("SPSSDxe", "5d787b6c-6254-43f5-a7a8-cb25329cf97e", ("SPSSDxe",), "QcomPkg/Drivers/SPSSDxe/SPSSDxe.inf"),
    ("MailboxDxe", "e3095547-34b8-4bd4-8d8f-c3223c30318d", ("MailboxDxe",), "QcomPkg/Drivers/MailboxDxe/MailboxDxe.inf"),
    ("QcomScmiDxe", "9585984c-f027-45e9-afdf-adaa6dfaaac7", ("QcomScmiDxe",), "QcomPkg/Drivers/QcomScmiDxe/QcomScmiDxe.inf"),
    ("QupDxe", "a16b79d2-afe0-4aed-a3ab-8ce3fd0f8c71", ("Qup", "QupDxe"), "QcomPkg/Drivers/QupDxe/QupDxe.inf"),
    ("UFSDxe", "0d35cd8e-97ea-4f9a-96af-0f0d89f76567", ("UFSDxe",), "QcomPkg/Drivers/UFSDxe/UFSDxe.inf"),
    ("UsbConfigDxe", "cd823a4d-7dec-4531-ae5d-4134fa4127b8", ("UsbConfigDxe",), "QcomPkg/Drivers/UsbConfigDxe/UsbConfigDxe.inf"),
    ("ClockDxe", "4db5dea6-5302-4d1a-8a82-677a683b0d29", ("ClockDxe",), "QcomPkg/Drivers/ClockDxe/ClockDxe.inf"),
    ("PmicDxe", "5776232e-082d-4b75-9a0e-fe1d13f7a5d9", ("PmicDxe",), "QcomPkg/Drivers/PmicDxe/PmicDxe.inf"),
    ("QcomWDogDxe", "040e1e61-0afb-411b-9ec9-00f3fc59cc13", ("QcomWDogDxe",), "QcomPkg/Drivers/QcomWDogDxe/QcomWDogDxe.inf"),
    ("ScmDxeCompat", "4b4973ee-401b-4f36-a6a9-533dfccdfc33", ("ScmDxeCompat",), "QcomPkg/Drivers/ScmDxeCompat/ScmDxeCompat.inf"),
    ("TzDxeLA", "cf6dfc66-14ab-4e13-84db-9c02912d1404", ("TzDxeLA",), "QcomPkg/Drivers/TzDxeLA/TzDxeLA.inf"),
    ("ShmBridgeDxeLA", "41ebb6a6-2c19-4c02-841d-848ce004a282", ("ShmBridgeDxeLA",), "QcomPkg/Drivers/ShmBridgeDxeLA/ShmBridgeDxeLA.inf"),
    ("QRKSDxe", "3cf7f36e-5a97-496a-bb4b-d4f9937fa311", ("QRKSDxe",), "QcomPkg/Drivers/QRKSDxe/QRKSDxe.inf"),
    ("DiskIoDxe", "6b38f7b4-ad98-40e9-9093-aca2b5a253c4", ("DiskIoDxe",), "QcomPkg/Drivers/DiskIoDxe/DiskIoDxe.inf"),
    ("PartitionDxe", "1fa1f39e-feff-4aae-bd7b-38a070a3b609", ("PartitionDxe",), "QcomPkg/Drivers/PartitionDxe/PartitionDxe.inf"),
    ("RngDxe", "b0d3689e-11f8-43c6-8ece-023a29cec35b", ("RngDxe",), "QcomPkg/Drivers/RNGDxe/RngDxe.inf"),
    ("SimpleTextInOutSerial", "857a8741-0eec-43bd-9482-27d14ed47d72", ("SimpleTextInOutSerial",), "QcomPkg/Drivers/SimpleTextInOutSerialDxe/SimpleTextInOutSerial.inf"),
    ("SPIDxe", "7a32bd23-f735-4f57-aa1a-447d2fe3be0d", ("SPI", "SPIDxe"), "QcomPkg/Drivers/SPIDxe/SPIDxe.inf"),
    ("SdccDxe", "f10f76db-42c1-533f-34a8-69be24653110", ("SdccDxe",), "QcomPkg/Drivers/SdccDxe/SdccDxe.inf"),
    ("PmicGlinkDxe", "6d4a9cf7-cc0c-42b0-aa89-f6a6a8d99273", ("PmicGlinkDxe",), "QcomPkg/Drivers/PmicGlinkDxe/PmicGlinkDxe.inf"),
    ("UsbPwrCtrlDxe", "11faed4c-b21f-4d88-8e48-c4c28a1e50df", ("UsbPwrCtrlDxe",), "QcomPkg/Drivers/UsbPwrCtrlDxe/UsbPwrCtrlDxe.inf"),
    ("TsensDxe", "f09ad92e-485c-9cdb-3e05-3385c38f94cc", ("TsensDxe",), "QcomPkg/Drivers/TsensDxe/TsensDxe.inf"),
    ("DDRInfoDxe", "7db0793a-4402-4be1-906e-d0fabad2707e", ("DDRInfoDxe",), "QcomPkg/Drivers/DDRInfoDxe/DDRInfoDxe.inf"),
    ("UsbfnDwc3Dxe", "94f8a6a7-dc34-4101-88c1-99179cceae83", ("UsbfnDwc3Dxe",), "QcomPkg/Drivers/UsbfnDwc3Dxe/UsbfnDwc3Dxe.inf"),
    ("XhciPciEmulationDxe", "beb12bee-f6e1-11e1-9fb8-6c626de4aeb1", ("XhciPciEmulation", "XhciPciEmulationDxe"), "QcomPkg/Drivers/XhciPciEmulationDxe/XhciPciEmulationDxe.inf"),
    ("XhciDxe", "b7f50e91-a759-412c-ade4-dcd03e7f7c28", ("XhciDxe",), "QcomPkg/Drivers/XhciDxe/XhciDxe.inf"),
    ("UsbBusDxe", "240612b7-a063-11d4-9a3a-0090273fc14d", ("UsbBusDxe",), "QcomPkg/Drivers/UsbBusDxe/UsbBusDxe.inf"),
    ("UsbMassStorageDxe", "9fb4b4a7-42c0-4bcd-8540-9bcc6711f83e", ("UsbMassStorageDxe",), "QcomPkg/Drivers/UsbMassStorageDxe/UsbMassStorageDxe.inf"),
    ("UsbMsdDxe", "5af77f10-90df-4e7e-8325-a17ec09d5443", ("UsbMsdDxe",), "QcomPkg/Drivers/UsbMsdDxe/UsbMsdDxe.inf"),
    ("UsbDeviceDxe", "3299a266-15f0-4346-8318-716336736d3e", ("UsbDeviceDxe",), "QcomPkg/Drivers/UsbDeviceDxe/UsbDeviceDxe.inf"),
    ("UsbInitDxe", "0a134f0e-075e-40b3-9c63-3b3906804663", ("UsbInitDxe",), "QcomPkg/Drivers/UsbInitDxe/UsbInitDxe.inf"),
    ("UCDxe", "5f0937cd-73f9-445e-b320-bb6fd5d3cbde", ("UCDxe",), "QcomPkg/Drivers/UCDxe/UCDxe.inf"),
    ("PILDxe", "1d317734-4083-47c6-83ea-e3a42f2a6bff", ("PILDxe",), "QcomPkg/Drivers/PILDxe/PILDxe.inf"),
    ("PILProxyDxe", "8cf9c920-d5e6-4dac-bef9-6e6a4eec7add", ("PILProxyDxe",), "QcomPkg/Drivers/PILProxyDxe/PILProxyDxe.inf"),
    ("FvDxe", "16ae0290-fd71-4e89-8fe1-39a838cb538d", ("FvDxe",), "QcomPkg/Drivers/FvUtilsDxe/FvDxe.inf"),
    ("ASN1X509Dxe", "c2f9a4f5-f7b4-43e7-ba99-5ea804cc103a", ("ASN1X509Dxe",), "QcomPkg/Drivers/ASN1X509Dxe/ASN1X509Dxe.inf"),
    ("SecRSADxe", "32c71e68-83a8-46ed-aed1-094e71b12057", ("SecRSADxe",), "QcomPkg/Drivers/SecRSADxe/SecRSADxe.inf"),
    ("HSUartDxe", "8c102bba-15a9-4c40-8599-6d0f5689da5b", ("HSUART", "HSUartDxe"), "QcomPkg/Drivers/HSUartDxe/HSUartDxe.inf"),
    ("QcomChargerDxeLA", "4bce7f36-428e-4393-99e3-7e0844404dba", ("QcomChargerDxeLA",), "QcomPkg/Drivers/QcomChargerDxeLA/QcomChargerDxeLA.inf"),
    ("ChargerExDxe", "2e3042f3-2bb9-463f-8866-56d75b7c4ab0", ("ChargerExDxe",), "QcomPkg/Drivers/ChargerExDxe/ChargerExDxe.inf"),
    ("EXFG", EXFG_PROTOCOL_GUID, ("EXFG",), "QcomPkg/Drivers/EXFG/EXFG.inf"),
]

# Open-source EDK2 / Project Mu modules present in stock APRIORI (mapped by stock APRIORI GUID or UI name)
OPEN_SOURCE_APRIORI_BY_UI: dict[str, str] = {
    "DxeCore": "MdeModulePkg/Core/Dxe/DxeMain.inf",
    "PCD": "MdeModulePkg/Universal/PCD/Dxe/Pcd.inf",
    "ReportStatusCodeRouterRuntimeDxe": "MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf",
    "StatusCodeHandlerRuntimeDxe": "MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf",
    "RuntimeDxe": "MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf",
    "ArmCpuDxe": "ArmPkg/Drivers/CpuDxe/CpuDxe.inf",
    "ArmGicDxe": "ArmPkg/Drivers/ArmGicDxe/ArmGicDxe.inf",
    "MetronomeDxe": "EmbeddedPkg/MetronomeDxe/MetronomeDxe.inf",
    "ArmTimerDxe": "ArmPkg/Drivers/TimerDxe/TimerDxe.inf",
    "EnglishDxe": "MdeModulePkg/Universal/Disk/UnicodeCollation/EnglishDxe/EnglishDxe.inf",
    "FvSimpleFileSystem": "MdeModulePkg/Universal/FvSimpleFileSystemDxe/FvSimpleFileSystemDxe.inf",
    "Fat": "FatPkg/EnhancedFatDxe/Fat.inf",
    "VariableDxe": "MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf",
    "VariableRuntimeDxe": "MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf",
    "WatchdogTimer": "MdeModulePkg/Universal/WatchdogTimerDxe/WatchdogTimer.inf",
    "RealTimeClock": "EmbeddedPkg/RealTimeClockRuntimeDxe/RealTimeClockRuntimeDxe.inf",
    "PrintDxe": "MdeModulePkg/Universal/PrintDxe/PrintDxe.inf",
    "DevicePathDxe": "MdeModulePkg/Universal/DevicePathDxe/DevicePathDxe.inf",
    "CapsuleRuntimeDxe": "MdeModulePkg/Universal/CapsuleRuntimeDxe/CapsuleRuntimeDxe.inf",
    "HiiDatabase": "MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf",
    "QcomBds": "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf",
    "BdsDxe": "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf",
    "DisplayDxe": "AndromedaPkg/Driver/SimpleFbDxe/SimpleFbDxe.inf",
    "ConPlatformDxe": "MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf",
    "ConSplitterDxe": "MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf",
    "GraphicsConsoleDxe": "MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def parse_pe_pdb(pe_bytes: bytes) -> str:
    for m in re.finditer(b"(?:RSDS.{20}|NB10.{12})([\x20-\x7e]{4,260})", pe_bytes):
        return m.group(1).decode("ascii", "ignore")
    return ""


def parse_sections(
    sec_buf: bytes,
    fv_collector: Callable[[bytes, str], None] | None = None,
    where: str = "outer",
) -> list[tuple[int, bytes]]:
    secs: list[tuple[int, bytes]] = []
    off = 0
    while off + 4 <= len(sec_buf):
        sz = sec_buf[off] | (sec_buf[off + 1] << 8) | (sec_buf[off + 2] << 16)
        stype = sec_buf[off + 3]
        hdr_len = 4
        if sz == 0xFFFFFF:
            if off + 8 > len(sec_buf):
                break
            sz = struct.unpack_from("<I", sec_buf, off + 4)[0]
            hdr_len = 8
        if sz < hdr_len or off + sz > len(sec_buf):
            break
        body = sec_buf[off + hdr_len : off + sz]
        secs.append((stype, body))
        if stype == 0x02 and len(body) >= 20:
            g = str(uuid.UUID(bytes_le=body[:16])).lower()
            doff = struct.unpack_from("<H", body, 16)[0]
            payload = sec_buf[off + doff : off + sz]
            if g == LZMA_CUSTOM_DECOMPRESS_GUID and payload:
                dec_lz = lzma.decompress(payload)
                parse_sections(dec_lz, fv_collector, "inner")
        elif stype == 0x17 and fv_collector is not None:
            fv_collector(body, where)
        off = align_up(off + sz, 4)
    return secs


def parse_fvs(buf: bytes, where: str = "outer") -> list[dict]:
    entries: list[dict] = []

    def _collect(b: bytes, w: str) -> None:
        pos = 0
        while pos < len(b):
            idx = b.find(b"_FVH", pos)
            if idx < 0 or idx < 0x28:
                break
            fv_start = idx - 0x28
            fv_guid = str(uuid.UUID(bytes_le=b[fv_start + 16 : fv_start + 32])).lower()
            fv_len = struct.unpack_from("<Q", b, fv_start + 32)[0]
            hdr_len, _, ext_off = struct.unpack_from("<HHH", b, fv_start + 48)
            ffs_off = fv_start + hdr_len
            if ext_off:
                ext_sz = struct.unpack_from("<I", b, fv_start + ext_off + 16)[0]
                ffs_off = align_up(fv_start + ext_off + ext_sz, 8)
            fv_end = min(len(b), fv_start + fv_len)
            while ffs_off + 24 <= fv_end:
                hdr = b[ffs_off : ffs_off + 24]
                if hdr == b"\xff" * 24 or hdr == b"\x00" * 24:
                    ffs_off += 8
                    continue
                fguid = str(uuid.UUID(bytes_le=hdr[:16])).lower()
                ftype = hdr[18]
                fattr = hdr[19]
                fsz = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
                fhl = 24
                if fattr & 0x01:
                    fsz = struct.unpack_from("<Q", b, ffs_off + 24)[0]
                    fhl = 32
                if fsz < fhl or ffs_off + fsz > fv_end:
                    break
                if ftype != 0xF0:
                    body = b[ffs_off + fhl : ffs_off + fsz]
                    secs = [(0x19, body)] if ftype == 0x01 else parse_sections(body, _collect, w)
                    ui = next(
                        (s[1].decode("utf-16le", "ignore").rstrip("\x00") for s in secs if s[0] == 0x15),
                        "",
                    )
                    pdb = ""
                    for st, sb in secs:
                        if st in (0x10, 0x12):
                            pdb = parse_pe_pdb(sb)
                            if pdb:
                                break
                    entries.append({
                        "where": w,
                        "fv_guid": fv_guid,
                        "guid": fguid,
                        "type": ftype,
                        "type_name": FTYPES.get(ftype, f"0x{ftype:02x}"),
                        "size": fsz,
                        "ui": ui,
                        "pdb": pdb,
                        "sections": secs,
                    })
                ffs_off = align_up(ffs_off + fsz, 8)
            pos = fv_end

    _collect(buf, where)
    return entries


def parse_fdt_nodes(buf: bytes) -> list[tuple[str, str, bytes]]:
    if len(buf) < 40:
        return []
    magic, _, off_struct, off_strings, _, _, _, _, _, sz_struct = struct.unpack_from(">10I", buf, 0)
    if magic != 0xD00DFEED:
        return []
    out: list[tuple[str, str, bytes]] = []
    p = off_struct
    end = min(len(buf), off_struct + sz_struct)
    path: list[str] = []
    while p + 4 <= end:
        tok = struct.unpack_from(">I", buf, p)[0]
        p += 4
        if tok == 1:
            nul = buf.find(b"\x00", p)
            if nul < 0:
                break
            name = buf[p:nul].decode("ascii", "replace")
            p = (nul + 4) & ~3
            path.append(name)
        elif tok == 2:
            if path:
                path.pop()
        elif tok == 3:
            if p + 8 > end:
                break
            plen, nameoff = struct.unpack_from(">II", buf, p)
            p += 8
            pval = buf[p : p + plen]
            p = (p + plen + 3) & ~3
            snul = buf.find(b"\x00", off_strings + nameoff)
            pname = buf[off_strings + nameoff : snul].decode("ascii", "replace")
            full = "/" + "/".join(x for x in path if x)
            out.append((full, pname, pval))
        elif tok == 9:
            break
    return out


# ---------------------------------------------------------------------------
# PE32+ & AArch64 Declarative Patch Engine (Relocation-Verified)
# ---------------------------------------------------------------------------

def parse_pe_sections(pe: bytes) -> list[tuple[str, int, int, int, int]]:
    assert pe[:2] == b"MZ", "Invalid PE MZ header"
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    assert pe[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", "Invalid PE signature"
    nsec = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    sh = e_lfanew + 24 + opt_sz
    secs: list[tuple[str, int, int, int, int]] = []
    for i in range(nsec):
        off = sh + i * 40
        name = pe[off : off + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsz, rva, rsz, rptr = struct.unpack_from("<4I", pe, off + 8)
        secs.append((name, vsz, rva, rsz, rptr))
    return secs


def raw_to_rva(secs: list[tuple[str, int, int, int, int]], raw_off: int) -> int:
    for _, _, srva, rsz, rptr in secs:
        if rptr <= raw_off < rptr + rsz:
            return srva + (raw_off - rptr)
    return raw_off


def rva_to_raw(secs: list[tuple[str, int, int, int, int]], rva: int) -> int:
    for _, vsz, srva, rsz, rptr in secs:
        if srva <= rva < srva + max(vsz, rsz):
            return rptr + (rva - srva)
    return rva


def parse_pe_relocs(pe: bytes) -> set[int]:
    """Return all target RVAs (and covered 8-byte pointer ranges) listed in .reloc."""
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    magic = struct.unpack_from("<H", pe, e_lfanew + 24)[0]
    dd_off = e_lfanew + 24 + (112 if magic == 0x20B else 96)
    reloc_rva, reloc_sz = struct.unpack_from("<II", pe, dd_off + 5 * 8)
    if reloc_rva == 0 or reloc_sz == 0:
        return set()
    secs = parse_pe_sections(pe)
    raw_start = rva_to_raw(secs, reloc_rva)
    pos = raw_start
    end = min(len(pe), raw_start + reloc_sz)
    covered_rvas: set[int] = set()
    while pos + 8 <= end:
        page_rva, blk_sz = struct.unpack_from("<II", pe, pos)
        if blk_sz < 8 or pos + blk_sz > end:
            break
        cnt = (blk_sz - 8) // 2
        for i in range(cnt):
            entry = struct.unpack_from("<H", pe, pos + 8 + i * 2)[0]
            rtype = entry >> 12
            roff = entry & 0xFFF
            if rtype == 10:  # IMAGE_REL_BASED_DIR64 (8 bytes)
                for b in range(8):
                    covered_rvas.add(page_rva + roff + b)
            elif rtype != 0:
                for b in range(4):
                    covered_rvas.add(page_rva + roff + b)
        pos += blk_sz
    return covered_rvas


def assert_no_reloc_overlap(relocs: set[int], rva_start: int, byte_len: int, label: str) -> None:
    collisions = sorted(r for r in range(rva_start, rva_start + byte_len) if r in relocs)
    if collisions:
        raise RuntimeError(
            f"{label}: PE .reloc collision in RVA [0x{rva_start:X}..0x{rva_start + byte_len:X}): "
            f"{[hex(c) for c in collisions[:8]]}"
        )


def encode_b(pc_rva: int, target_rva: int) -> bytes:
    diff = target_rva - pc_rva
    assert diff % 4 == 0, f"Unaligned B target 0x{target_rva:X} from 0x{pc_rva:X}"
    imm26 = (diff // 4) & 0x03FFFFFF
    return struct.pack("<I", 0x14000000 | imm26)


def encode_bl(pc_rva: int, target_rva: int) -> bytes:
    diff = target_rva - pc_rva
    assert diff % 4 == 0, f"Unaligned BL target 0x{target_rva:X} from 0x{pc_rva:X}"
    imm26 = (diff // 4) & 0x03FFFFFF
    return struct.pack("<I", 0x94000000 | imm26)


def encode_adr(rd: int, pc_rva: int, target_rva: int) -> bytes:
    diff = target_rva - pc_rva
    assert -(1 << 20) <= diff < (1 << 20), f"ADR out of +-1MiB range: 0x{pc_rva:X} -> 0x{target_rva:X}"
    imm = diff & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return struct.pack("<I", 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F))


def encode_adrp(rd: int, pc_rva: int, target_rva: int) -> bytes:
    page_diff = ((target_rva & ~0xFFF) - (pc_rva & ~0xFFF)) >> 12
    assert -(1 << 20) <= page_diff < (1 << 20), f"ADRP out of range: 0x{pc_rva:X} -> 0x{target_rva:X}"
    imm = page_diff & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return struct.pack("<I", 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F))


def encode_ldr_u64_imm(rt: int, rn: int, byte_offset: int) -> bytes:
    assert byte_offset % 8 == 0 and 0 <= byte_offset < 32768, f"Invalid LDR X offset {byte_offset}"
    imm12 = (byte_offset // 8) & 0xFFF
    return struct.pack("<I", 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F))


def decode_cond_or_cbz_target(insn: int, pc_rva: int) -> int:
    """Decode B.cond (0x54......) or CBZ/CBNZ (0x34/0x35/0xB4/0xB5......) imm19 target."""
    top = insn & 0x7E000000
    assert top in (0x34000000, 0x54000000), f"Not a CBZ/CBNZ/B.cond instruction: 0x{insn:08X}"
    imm19 = (insn >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= 1 << 19
    return pc_rva + imm19 * 4


def find_unique_masked_seq(
    pe: bytes,
    text_ptr: int,
    text_rsz: int,
    pattern: list[tuple[int, int]],
    label: str,
) -> int:
    """Locate a unique 4-byte-aligned AArch64 instruction sequence (value, mask) in .text."""
    seq_bytes = len(pattern) * 4
    hits: list[int] = []
    for rel in range(0, text_rsz - seq_bytes + 4, 4):
        raw_off = text_ptr + rel
        ok = True
        for idx, (val, mask) in enumerate(pattern):
            insn = struct.unpack_from("<I", pe, raw_off + idx * 4)[0]
            if (insn & mask) != (val & mask):
                ok = False
                break
        if ok:
            hits.append(raw_off)
    if len(hits) != 1:
        raise RuntimeError(f"{label}: expected exactly 1 signature match, found {len(hits)} ({[hex(h) for h in hits]})")
    return hits[0]


def discover_pmic_gbs_rva(pe: bytes, text_rva: int, text_rsz: int, text_ptr: int) -> int:
    """Discover gBS global pointer RVA via EFI_BOOT_SERVICES->LocateProtocol ([reg, #320]) call sites."""
    counts: dict[int, int] = {}
    for rel in range(8, text_rsz - 4, 4):
        insn = struct.unpack_from("<I", pe, text_ptr + rel)[0]
        if (insn & 0xFFC00000) == 0xF9400000 and ((insn >> 10) & 0xFFF) * 8 == 320:
            rn = (insn >> 5) & 0x1F
            for back2 in range(4, 24, 4):
                if rel - back2 < 4:
                    break
                i_ldr = struct.unpack_from("<I", pe, text_ptr + rel - back2)[0]
                if (i_ldr & 0xFFC00000) == 0xF9400000 and (i_ldr & 0x1F) == rn:
                    rb = (i_ldr >> 5) & 0x1F
                    off_b = ((i_ldr >> 10) & 0xFFF) * 8
                    for back1 in range(back2 + 4, back2 + 20, 4):
                        if rel - back1 < 0:
                            break
                        i_adrp = struct.unpack_from("<I", pe, text_ptr + rel - back1)[0]
                        if (i_adrp & 0x9F000000) == 0x90000000 and (i_adrp & 0x1F) == rb:
                            imm21 = (((i_adrp >> 5) & 0x7FFFF) << 2) | ((i_adrp >> 29) & 3)
                            if imm21 & (1 << 20):
                                imm21 -= 1 << 21
                            pc = text_rva + rel - back1
                            addr = ((pc & ~0xFFF) + (imm21 << 12)) + off_b
                            counts[addr] = counts.get(addr, 0) + 1
                            break
                    break
    if len(counts) != 1:
        raise RuntimeError(f"PmicDxe: expected unique gBS pointer, found {[(hex(k), v) for k, v in counts.items()]}")
    return next(iter(counts.keys()))


def discover_pmic_cache_slot_rva(
    pe: bytes,
    secs: list[tuple[str, int, int, int, int]],
    relocs: set[int],
) -> int:
    """Allocate an unreferenced, relocation-free, zero-initialized 8-byte pointer slot at .data tail."""
    _, text_vsz, text_rva, text_rsz, text_ptr = next(s for s in secs if s[0] == ".text")
    _, data_vsz, data_rva, data_rsz, data_ptr = next(s for s in secs if s[0] == ".data")
    del text_vsz
    data_len = min(data_vsz, data_rsz)
    data_end_rva = data_rva + data_len

    # 1. Highest non-zero byte in .data
    data_bytes = pe[data_ptr : data_ptr + data_len]
    last_nz = len(data_bytes) - 1
    while last_nz >= 0 and data_bytes[last_nz] == 0:
        last_nz -= 1
    last_nz_rva = data_rva + max(last_nz, 0)

    # 2. Highest .text ADRP + ADD/LDR/STR reference into .data/.bss
    max_ref_rva = data_rva
    for rel in range(0, text_rsz - 4, 4):
        pc = text_rva + rel
        i1 = struct.unpack_from("<I", pe, text_ptr + rel)[0]
        if (i1 & 0x9F000000) == 0x90000000:
            rd = i1 & 0x1F
            imm = (((i1 >> 5) & 0x7FFFF) << 2) | ((i1 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (pc & ~0xFFF) + (imm << 12)
            if data_rva <= page < data_end_rva:
                for d in (4, 8, 12):
                    if rel + d + 4 > text_rsz:
                        break
                    i2 = struct.unpack_from("<I", pe, text_ptr + rel + d)[0]
                    off = None
                    if (i2 & 0xFF800000) == 0x91000000 and ((i2 >> 5) & 0x1F) == rd:
                        off = ((i2 >> 10) & 0xFFF) << (12 if ((i2 >> 22) & 1) else 0)
                    elif (i2 & 0x3B000000) == 0x39000000 and ((i2 >> 5) & 0x1F) == rd:
                        sz_log2 = (i2 >> 30) & 3
                        off = ((i2 >> 10) & 0xFFF) << sz_log2
                    if off is not None:
                        max_ref_rva = max(max_ref_rva, page + off)

    slot_rva = (data_end_rva - 0x18) & ~0x7
    safe_floor = max(last_nz_rva, max_ref_rva) + 0x20
    if slot_rva < safe_floor or slot_rva + 8 > data_end_rva:
        raise RuntimeError(
            f"PmicDxe: insufficient free .data tail for 8-byte cache slot "
            f"(last_nz=0x{last_nz_rva:X}, max_ref=0x{max_ref_rva:X}, end=0x{data_end_rva:X})"
        )
    slot_raw = rva_to_raw(secs, slot_rva)
    if pe[slot_raw : slot_raw + 8] != b"\x00" * 8:
        raise RuntimeError(f"PmicDxe: candidate cache slot 0x{slot_rva:X} is non-zero")
    assert_no_reloc_overlap(relocs, slot_rva, 8, "PmicDxe.cache_slot")
    return slot_rva


def assemble_pmic_exfg_trampoline(
    func_rva: int,
    gbs_rva: int,
    exfg_guid_rva: int,
    cache_slot_rva: int,
) -> bytes:
    """Assemble the 176-byte AArch64 read-only EXFG->EFI_GetOneVbat trampoline for pm_chg_get_vbatt."""
    insns: list[bytes] = [
        bytes.fromhex("410500b4"),  # +0x00: cbz x1, +0xa8 (return EFI_INVALID_PARAMETER if OutMv == NULL)
        bytes.fromhex("fd7bbea9"),  # +0x04: stp x29, x30, [sp, #-0x20]!
        bytes.fromhex("f35301a9"),  # +0x08: stp x19, x20, [sp, #0x10]
        bytes.fromhex("fd030091"),  # +0x0C: mov x29, sp
        bytes.fromhex("f30301aa"),  # +0x10: mov x19, x1
        bytes.fromhex("1f2003d5"),  # +0x14: nop
        encode_adr(20, func_rva + 0x18, cache_slot_rva),  # +0x18: adr x20, <cache_slot>
        bytes.fromhex("880240f9"),  # +0x1C: ldr x8, [x20]
        bytes.fromhex("a80100b5"),  # +0x20: cbnz x8, +0x34 (cached protocol fast-path)
        encode_adrp(8, func_rva + 0x24, gbs_rva),  # +0x24: adrp x8, <gBS_page>
        encode_ldr_u64_imm(8, 8, gbs_rva & 0xFFF),  # +0x28: ldr x8, [x8, #<gBS_lo>]
        bytes.fromhex("680300b4"),  # +0x2C: cbz x8, +0x6c (fail)
        bytes.fromhex("1f2003d5"),  # +0x30: nop
        encode_adr(0, func_rva + 0x34, exfg_guid_rva),  # +0x34: adr x0, <gEfiExFgProtocolGuid>
        bytes.fromhex("e1031faa"),  # +0x38: mov x1, xzr
        bytes.fromhex("e20314aa"),  # +0x3C: mov x2, x20
        bytes.fromhex("08a140f9"),  # +0x40: ldr x8, [x8, #0x140] (gBS->LocateProtocol)
        bytes.fromhex("00013fd6"),  # +0x44: blr x8
        bytes.fromhex("800200b5"),  # +0x48: cbnz x0, +0x50 (fail)
        bytes.fromhex("880240f9"),  # +0x4C: ldr x8, [x20]
        bytes.fromhex("480200b4"),  # +0x50: cbz x8, +0x48 (fail)
        bytes.fromhex("090d40f9"),  # +0x54: ldr x9, [x8, #0x18] (EFI_GetOneVbat)
        bytes.fromhex("e00313aa"),  # +0x58: mov x0, x19
        bytes.fromhex("20013fd6"),  # +0x5C: blr x9
        bytes.fromhex("800100b4"),  # +0x60: cbz x0, +0x30 (done)
        bytes.fromhex("880240f9"),  # +0x64: ldr x8, [x20]
        bytes.fromhex("090540f9"),  # +0x68: ldr x9, [x8, #0x08] (fallback init/refresh)
        bytes.fromhex("e0031f2a"),  # +0x6C: mov w0, wzr
        bytes.fromhex("20013fd6"),  # +0x70: blr x9
        bytes.fromhex("880240f9"),  # +0x74: ldr x8, [x20]
        bytes.fromhex("090d40f9"),  # +0x78: ldr x9, [x8, #0x18] (retry EFI_GetOneVbat)
        bytes.fromhex("e00313aa"),  # +0x7C: mov x0, x19
        bytes.fromhex("20013fd6"),  # +0x80: blr x9
        bytes.fromhex("1f0000f1"),  # +0x84: cmp x0, #0
        bytes.fromhex("e0079f1a"),  # +0x88: cset w0, ne
        bytes.fromhex("04000014"),  # +0x8C: b +0x10 (epilogue)
        bytes.fromhex("e0031f2a"),  # +0x90: mov w0, wzr (success)
        bytes.fromhex("02000014"),  # +0x94: b +0x08 (epilogue)
        bytes.fromhex("20008052"),  # +0x98: mov w0, #1 (error)
        bytes.fromhex("f35341a9"),  # +0x9C: ldp x19, x20, [sp, #0x10]
        bytes.fromhex("fd7bc2a8"),  # +0xA0: ldp x29, x30, [sp], #0x20
        bytes.fromhex("c0035fd6"),  # +0xA4: ret
        bytes.fromhex("40008052"),  # +0xA8: mov w0, #2 (null arg error)
        bytes.fromhex("c0035fd6"),  # +0xAC: ret
    ]
    blob = b"".join(insns)
    assert len(blob) == 176
    return blob


def find_adrp_add_string_refs(
    pe: bytes,
    text_rva: int,
    text_rsz: int,
    text_ptr: int,
    target_rva: int,
) -> list[int]:
    tpage = target_rva & ~0xFFF
    tlo = target_rva & 0xFFF
    hits: list[int] = []
    for rel in range(0, text_rsz - 8, 4):
        i1 = struct.unpack_from("<I", pe, text_ptr + rel)[0]
        if (i1 & 0x9F000000) != 0x90000000:
            continue
        rd = i1 & 0x1F
        imm21 = (((i1 >> 5) & 0x7FFFF) << 2) | ((i1 >> 29) & 3)
        if imm21 & (1 << 20):
            imm21 -= 1 << 21
        pc = text_rva + rel
        if ((pc & ~0xFFF) + (imm21 << 12)) != tpage:
            continue
        for d in range(4, 20, 4):
            if rel + d + 4 > text_rsz:
                break
            i2 = struct.unpack_from("<I", pe, text_ptr + rel + d)[0]
            if (i2 & 0xFF800000) == 0x91000000 and (i2 & 0x1F) == rd and ((i2 >> 5) & 0x1F) == rd:
                imm12 = ((i2 >> 10) & 0xFFF) << (12 if ((i2 >> 22) & 1) else 0)
                if imm12 == tlo:
                    hits.append(text_ptr + rel)
                    break
    return hits


def apply_declarative_dxe_patches(drv_name: str, pe_bytes: bytes) -> tuple[bytes, list[dict]]:
    """Apply declarative AArch64 compatibility patches for SM8750 Xiaomi Post-ABL DXEs."""
    secs = parse_pe_sections(pe_bytes)
    relocs = parse_pe_relocs(pe_bytes)
    _, _, text_rva, text_rsz, text_ptr = next(s for s in secs if s[0] == ".text")
    buf = bytearray(pe_bytes)
    applied: list[dict] = []

    def _write(raw_off: int, patch: bytes, rule_id: str, desc: str, meta: dict | None = None) -> None:
        rva = raw_to_rva(secs, raw_off)
        assert_no_reloc_overlap(relocs, rva, len(patch), f"{drv_name}:{rule_id}")
        orig = bytes(buf[raw_off : raw_off + len(patch)])
        buf[raw_off : raw_off + len(patch)] = patch
        rec = {
            "rule_id": rule_id,
            "description": desc,
            "offset": f"0x{raw_off:05X}",
            "rva": f"0x{rva:05X}",
            "orig_hex": orig.hex(),
            "patch_hex": patch.hex(),
            "reloc_safe": True,
        }
        if meta:
            rec.update(meta)
        applied.append(rec)

    MOV_W0_0_RET = bytes.fromhex("00008052c0035fd6")

    if drv_name == "ClockDxe":
        # Match end of Clock_DriverInit before SM8750 CESTA re-init loop:
        #   ldr w8, [x19, #8]; add x21, x21, #1; cmp x21, x8; b.lo ...; adrp x8, ...; ldr w8, [x8, #imm]; cbz w8, <skip>
        hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xB9400A68, 0xFFFFFFFF),
                (0x910006B5, 0xFFFFFFFF),
                (0xEB0802BF, 0xFFFFFFFF),
                (0x54000003, 0xFF00001F),
                (0x90000008, 0x9F00001F),  # <-- patch site (+16)
                (0xB9400108, 0xFFC003FF),
                (0x34000008, 0xFF00001F),  # cbz w8, <skip_target>
            ],
            "ClockDxe:skip_cesta_reinit",
        )
        patch_off = hit + 16
        patch_rva = raw_to_rva(secs, patch_off)
        cbz_insn = struct.unpack_from("<I", pe_bytes, patch_off + 8)[0]
        skip_target = decode_cond_or_cbz_target(cbz_insn, patch_rva + 8)
        _write(
            patch_off,
            encode_b(patch_rva, skip_target),
            "clock_skip_disp_cesta_loop",
            "Skip SM8750 disp_cesta re-init loop in Clock_DriverInit to preserve Stock ABL DSI Auto-Refresh",
            {"branch_target_rva": f"0x{skip_target:05X}"},
        )

    elif drv_name == "SPMIDxe":
        hit0 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xB4000540, 0xFF00001F),
                (0xA9BA7BFD, 0xFFFFFFFF),
                (0xF9000BFB, 0xFFFFFFFF),
                (0xA90267FA, 0xFFFFFFFF),
                (0xA9035FF8, 0xFFFFFFFF),
                (0xA90457F6, 0xFFFFFFFF),
            ],
            "SPMIDxe:block_spmi_write",
        )
        _write(hit0, MOV_W0_0_RET, "spmi_block_write_path", "Intercept SPMI write path in Post-ABL")

        hit1 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xA9BD7BFD, 0xFFFFFFFF),
                (0xA90157F6, 0xFFFFFFFF),
                (0xA9024FF4, 0xFFFFFFFF),
                (0x910003FD, 0xFFFFFFFF),
                (0xF9400016, 0xFFFFFFFF),
                (0xAA0003F3, 0xFFFFFFFF),
                (0x2A0103F4, 0xFFFFFFFF),
            ],
            "SPMIDxe:skip_reinit",
        )
        _write(hit1, MOV_W0_0_RET, "spmi_skip_channel_reinit", "Skip secondary SPMI channel initialization")

    elif drv_name == "QcomWDogDxe":
        hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xA9BE7BFD, 0xFFFFFFFF),
                (0xF9000BF3, 0xFFFFFFFF),
                (0x910003FD, 0xFFFFFFFF),
                (0x90000013, 0x9F00001F),
                (0xF9412E68, 0xFFC003FF),
                (0xB4000068, 0xFF00001F),
                (0xAA1F03E0, 0xFFFFFFFF),
            ],
            "QcomWDogDxe:skip_reinit",
        )
        _write(hit, MOV_W0_0_RET, "wdog_skip_post_abl_reinit", "Skip secondary hardware watchdog init")

    elif drv_name == "UsbConfigDxe":
        hit0 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xD63F0120, 0xFFFFFFFF),
                (0xAA0003F3, 0xFFFFFFFF),
                (0x90000008, 0x9F00001F),
                (0xF9400108, 0xFFC003FF),
                (0xB5000008, 0xFF00001F),  # <-- patch site (+16): cbnz x8, <skip>
                (0xF9400008, 0xFFC0001F),
            ],
            "UsbConfigDxe:skip_iommu_rebind",
        )
        p0 = hit0 + 16
        p0_rva = raw_to_rva(secs, p0)
        t0 = decode_cond_or_cbz_target(struct.unpack_from("<I", pe_bytes, p0)[0], p0_rva)
        _write(p0, encode_b(p0_rva, t0), "usb_skip_secondary_iommu", "Skip secondary USB HAL IOMMU bind")

        hit1 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0x39400108, 0xFFC003FF),
                (0x34000188, 0xFFFFFFFF),
                (0x90000008, 0x9F00001F),
                (0x39400108, 0xFFC003FF),
                (0x34000008, 0xFF00001F),  # <-- patch site (+16): cbz w8, <skip>
                (0xF9400008, 0xFFC0001F),
                (0x90000001, 0x9F00001F),
                (0xF9400000, 0xFFC0001F),
            ],
            "UsbConfigDxe:keep_usb0_on_ebs",
        )
        p1 = hit1 + 16
        p1_rva = raw_to_rva(secs, p1)
        t1 = decode_cond_or_cbz_target(struct.unpack_from("<I", pe_bytes, p1)[0], p1_rva)
        _write(p1, encode_b(p1_rva, t1), "usb_keep_controller_on_ebs", "Keep USB0 controller state on ExitBootServices")

    elif drv_name == "EXFG":
        hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xF940A108, 0xFFFFFFFF),
                (0xD63F0100, 0xFFFFFFFF),
                (0xF9400288, 0xFFFFFFFF),
                (0xB40000C8, 0xFF00001F),
                (0xB50000A0, 0xFF00001F),
                (0x72001E7F, 0xFFFFFFFF),  # tst w3, #0xff
                (0x54000000, 0xFF00001F),  # <-- patch site (+24): b.eq <skip>
                (0x94000000, 0xFC000000),  # bl cp_i2c_init
            ],
            "EXFG:skip_cp_i2c_init",
        )
        p = hit + 24
        p_rva = raw_to_rva(secs, p)
        target = decode_cond_or_cbz_target(struct.unpack_from("<I", pe_bytes, p)[0], p_rva)
        _write(p, encode_b(p_rva, target), "exfg_readonly_i2c_telemetry", "Skip cp_i2c_init write sequence in ExFg_Init")

    elif drv_name == "UFSDxe":
        # Patch #0: Keep Stock ABL UFS controller state (mov x1, #1; bl <keep_init_helper>)
        keep_helper_raw = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xD102C3FF, 0xFFFFFFFF),
                (0xA9087BFD, 0xFFFFFFFF),
                (0xF9004BF5, 0xFFFFFFFF),
                (0xA90A4FF4, 0xFFFFFFFF),
                (0x910203FD, 0xFFFFFFFF),
                (0x90000008, 0x9F00001F),
                (0x2A0103F3, 0xFFFFFFFF),
                (0xAA0003F4, 0xFFFFFFFF),
            ],
            "UFSDxe:keep_init_helper",
        )
        keep_helper_rva = raw_to_rva(secs, keep_helper_raw)
        call0_hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xAA1303E0, 0xFFFFFFFF),
                (0x7103429F, 0xFFFFFFFF),  # cmp w20, #0xd0
                (0x540003A1, 0xFF00001F),
                (0x94000000, 0xFC000000),  # <-- patch site (+12)
                (0x35000000, 0xFF00001F),
                (0xAA1303E0, 0xFFFFFFFF),
            ],
            "UFSDxe:keep_ctrl_callsite",
        )
        p0 = call0_hit + 12
        p0_rva = raw_to_rva(secs, p0)
        patch0 = bytes.fromhex("210080d2") + encode_bl(p0_rva + 4, keep_helper_rva)
        _write(
            p0,
            patch0,
            "ufs_keep_abl_controller_state",
            "Pass KeepState=1 to UFS controller handoff helper",
            {"bl_target_rva": f"0x{keep_helper_rva:05X}"},
        )

        # Patch #1: Skip secondary UFS IOMMU/reset branch and call read-only query helper
        ro_query_raw = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xA9BB7BFD, 0xFFFFFFFF),
                (0xA90167FA, 0xFFFFFFFF),
                (0xA9025FF8, 0xFFFFFFFF),
                (0xA90357F6, 0xFFFFFFFF),
                (0xA9044FF4, 0xFFFFFFFF),
                (0x910003FD, 0xFFFFFFFF),
                (0x3952A408, 0xFFFFFFFF),
                (0xAA0003F3, 0xFFFFFFFF),
            ],
            "UFSDxe:ro_query_helper",
        )
        ro_query_rva = raw_to_rva(secs, ro_query_raw)
        call1_hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xAA0003F3, 0xFFFFFFFF),
                (0xF9400108, 0xFFFFFFFF),
                (0xF81F03A8, 0xFFFFFFFF),
                (0xB90027FF, 0xFFFFFFFF),
                (0x94000000, 0xFC000000),
                (0x340000C0, 0xFFFFFFFF),  # <-- patch site (+20): cbz w0, +0x18
                (0x2A0003F6, 0xFFFFFFFF),
                (0xAA1303E0, 0xFFFFFFFF),
                (0x528003E1, 0xFFFFFFFF),
            ],
            "UFSDxe:skip_secondary_reset",
        )
        p1 = call1_hit + 20
        p1_rva = raw_to_rva(secs, p1)
        cbz_dest = decode_cond_or_cbz_target(struct.unpack_from("<I", pe_bytes, p1)[0], p1_rva)
        patch1 = (
            bytes.fromhex("e00313aa")  # mov x0, x19
            + bytes.fromhex("01008052")  # mov w1, #0
            + encode_bl(p1_rva + 8, ro_query_rva)
            + encode_b(p1_rva + 12, cbz_dest)
        )
        _write(
            p1,
            patch1,
            "ufs_skip_secondary_iommu_reset",
            "Replace secondary UFS reset branch with read-only state query",
            {"bl_target_rva": f"0x{ro_query_rva:05X}", "b_target_rva": f"0x{cbz_dest:05X}"},
        )

        # Patch #2: Skip UFS deinit on ExitBootServices
        hit2 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xD10103FF, 0xFFFFFFFF),
                (0xA9017BFD, 0xFFFFFFFF),
                (0xF90013F5, 0xFFFFFFFF),
                (0xA9034FF4, 0xFFFFFFFF),
                (0x910043FD, 0xFFFFFFFF),
                (0x90000013, 0x9F00001F),
                (0xF90007FF, 0xFFFFFFFF),
                (0x39794268, 0xFFFFFFFF),
            ],
            "UFSDxe:skip_ebs_deinit",
        )
        _write(hit2, MOV_W0_0_RET, "ufs_skip_ebs_deinit", "Skip UFS controller shutdown on ExitBootServices")

    elif drv_name == "PmicDxe":
        # Patch #0: pm_post_pmic_initialization (mov w1, #2161; mov w2, #9)
        hit0 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xA9BE7BFD, 0xFFFFFFFF),
                (0xF9000BF3, 0xFFFFFFFF),
                (0x910003FD, 0xFFFFFFFF),
                (0x94000000, 0xFC000000),
                (0xAA0003F3, 0xFFFFFFFF),
                (0x52810E21, 0xFFFFFFFF),  # mov w1, #0x871 (2161)
                (0x52800122, 0xFFFFFFFF),  # mov w2, #9
            ],
            "PmicDxe:pm_post_pmic_init",
        )
        _write(hit0, MOV_W0_0_RET, "pmic_skip_post_init", "Skip pm_post_pmic_initialization")

        # Patch #1: SPMI long-write wrapper (ldr x7, [x8, #16]; mov w6, w5; mov x5, x4)
        hit1 = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xA9BF7BFD, 0xFFFFFFFF),
                (0x910003FD, 0xFFFFFFFF),
                (0x90000008, 0x9F00001F),
                (0xF9400108, 0xFFC003FF),
                (0xB4000168, 0xFFFFFFFF),
                (0xF9400907, 0xFFFFFFFF),
                (0x2A0503E6, 0xFFFFFFFF),
                (0xAA0403E5, 0xFFFFFFFF),
            ],
            "PmicDxe:block_spmi_long_write",
        )
        _write(hit1, MOV_W0_0_RET, "pmic_block_spmi_long_write", "Block SPMI long-write wrapper in Post-ABL")

        # Patch #2: pm_chg_get_vbatt -> 176B read-only EXFG->EFI_GetOneVbat trampoline
        vbatt_hit = find_unique_masked_seq(
            pe_bytes,
            text_ptr,
            text_rsz,
            [
                (0xB9401FA1, 0xFFFFFFFF),  # preceding caller tail: ldr w1, [x29, #0x1c]
                (0x94000000, 0xFC000000),
                (0xF100001F, 0xFFFFFFFF),
                (0x1A9F07E8, 0xFFFFFFFF),
                (0x17FFFFF5, 0xFFFFFFFF),
                (0x14000000, 0xFC000000),
                (0xD10103FF, 0xFFFFFFFF),  # <-- pm_chg_get_vbatt entry (+24)
                (0xA9027BFD, 0xFFFFFFFF),
                (0xA9034FF4, 0xFFFFFFFF),
                (0x910083FD, 0xFFFFFFFF),
            ],
            "PmicDxe:pm_chg_get_vbatt",
        )
        func_raw = vbatt_hit + 24
        func_rva = raw_to_rva(secs, func_raw)
        gbs_rva = discover_pmic_gbs_rva(pe_bytes, text_rva, text_rsz, text_ptr)
        guid_le = uuid.UUID(EXFG_PROTOCOL_GUID).bytes_le
        guid_hits = [i for i in range(len(pe_bytes)) if pe_bytes[i : i + 16] == guid_le]
        if len(guid_hits) != 1:
            raise RuntimeError(f"PmicDxe: expected unique EXFG GUID in .data, found {[hex(x) for x in guid_hits]}")
        exfg_guid_rva = raw_to_rva(secs, guid_hits[0])
        cache_slot_rva = discover_pmic_cache_slot_rva(pe_bytes, secs, relocs)
        trampoline = assemble_pmic_exfg_trampoline(func_rva, gbs_rva, exfg_guid_rva, cache_slot_rva)
        _write(
            func_raw,
            trampoline,
            "pmic_vbatt_exfg_trampoline",
            "Redirect pm_chg_get_vbatt to read-only EXFG->EFI_GetOneVbat via gBS->LocateProtocol",
            {
                "gbs_rva": f"0x{gbs_rva:05X}",
                "exfg_guid_rva": f"0x{exfg_guid_rva:05X}",
                "cache_slot_rva": f"0x{cache_slot_rva:05X}",
            },
        )

    elif drv_name == "QcomChargerDxeLA":
        bt_raw = pe_bytes.find(b"BATT_THERM\x00")
        if bt_raw < 0:
            raise RuntimeError("QcomChargerDxeLA: missing 'BATT_THERM' string")
        bt_rva = raw_to_rva(secs, bt_raw)
        refs = find_adrp_add_string_refs(pe_bytes, text_rva, text_rsz, text_ptr, bt_rva)
        if len(refs) != 1:
            raise RuntimeError(f"QcomChargerDxeLA: expected 1 'BATT_THERM' ADRP+ADD ref, found {[hex(r) for r in refs]}")
        ref_raw = refs[0]
        # Verify expected call sequence:
        #   +0x00: adrp x0, ...; +0x04: mov w1, #0xb; +0x08: add x0, x0, ...; +0x0C: add x2, sp, #0x18;
        #   +0x10: bl <adc_read>; +0x14: adrp x21, ...; +0x18: ldr w2, [sp, #0x1c]
        i_mov = struct.unpack_from("<I", pe_bytes, ref_raw + 4)[0]
        i_bl = struct.unpack_from("<I", pe_bytes, ref_raw + 16)[0]
        i_ldr = struct.unpack_from("<I", pe_bytes, ref_raw + 24)[0]
        if i_mov != 0x52800161 or (i_bl & 0xFC000000) != 0x94000000 or i_ldr != 0xB9401FE2:
            raise RuntimeError(
                f"QcomChargerDxeLA: unexpected instructions around BATT_THERM ref @ 0x{ref_raw:X}: "
                f"mov=0x{i_mov:08X} bl=0x{i_bl:08X} ldr=0x{i_ldr:08X}"
            )
        _write(ref_raw + 16, bytes.fromhex("e0031faa"), "charger_skip_batt_therm_adc", "Skip BATT_THERM SPMI ADC call (mov x0, xzr)")
        _write(ref_raw + 24, bytes.fromhex("22038052"), "charger_const_25c_temp", "Force constant 25C temperature reading (mov w2, #25)")

    return bytes(buf), applied


# ---------------------------------------------------------------------------
# Verification Helpers for SecProtocolFinder, xbl_config, vendor_boot, init_boot, AVB
# ---------------------------------------------------------------------------

def verify_pakala_sec_finder(uefi_raw: bytes) -> dict:
    fv0_idx = uefi_raw.find(b"_FVH")
    if fv0_idx < 0x28:
        raise RuntimeError("uefi.elf: outer _FVH signature not found")
    fv = uefi_raw[fv0_idx - 0x28 :]
    te_off = 0x1000
    while te_off + 4 <= len(fv) and struct.unpack_from("<I", fv, te_off)[0] != 0xAA645A56:
        te_off += 4
    if te_off + 40 > len(fv):
        raise RuntimeError("uefi.elf: XBLCore TE magic 0xAA645A56 not found")
    te_phys = 0xA7000000 + te_off
    file_size = struct.unpack_from("<I", fv, te_off - 4)[0] & 0xFFFFFF
    te = fv[te_off : te_off + file_size]
    nsec = te[4]
    stripped = struct.unpack_from("<H", te, 6)[0]
    img_base = struct.unpack_from("<Q", te, 16)[0]
    te_hdr_sz = 40

    def te_to_va(off: int) -> int:
        return img_base + off + stripped - te_hdr_sz

    def decode_adrp(insn: int, pc_va: int) -> tuple[int, int] | None:
        if (insn & 0x9F000000) != 0x90000000:
            return None
        rd = insn & 0x1F
        if rd == 31:
            return None
        imm21 = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
        if imm21 & (1 << 20):
            imm21 -= 1 << 21
        return rd, (pc_va & ~0xFFF) + (imm21 << 12)

    def decode_add64(insn: int) -> tuple[int, int, int] | None:
        if (insn & 0xFF800000) != 0x91000000:
            return None
        rd, rn = insn & 0x1F, (insn >> 5) & 0x1F
        if rd == 31 or rn == 31:
            return None
        imm12 = ((insn >> 10) & 0xFFF) << (12 if ((insn >> 22) & 1) else 0)
        return rd, rn, imm12

    def is_term(insn: int) -> bool:
        return insn == 0xD65F03C0 or (insn & 0xFC000000) in (0x94000000, 0x14000000)

    def find_proto(guid_str: str) -> int:
        gbytes = uuid.UUID(guid_str).bytes_le
        guid_off = te.find(gbytes)
        if guid_off < 0 or guid_off % 4 != 0:
            raise RuntimeError(f"XBLCore TE: protocol GUID {guid_str} not found")
        te_va_start = te_to_va(0)
        te_va_end = te_to_va(file_size)
        guid_va = te_to_va(guid_off)
        code_start = (te_hdr_sz + nsec * 40 + 3) & ~3
        fallback = 0
        for off in range(code_start, file_size - 8, 4):
            a = decode_adrp(struct.unpack_from("<I", te, off)[0], te_to_va(off))
            if not a:
                continue
            rd1, page1 = a
            guid_add_off = 0
            for d in range(4, 24, 4):
                if off + d + 4 > file_size:
                    break
                i2 = struct.unpack_from("<I", te, off + d)[0]
                if is_term(i2):
                    break
                ad = decode_add64(i2)
                if ad and ad[0] == rd1 and ad[1] == rd1:
                    if page1 + ad[2] == guid_va:
                        guid_add_off = off + d
                    break
            if not guid_add_off:
                continue
            ws = max(code_start, off - 28)
            we = min(file_size - 4, guid_add_off + 24)
            cur = off
            while cur > ws:
                cur -= 4
                if is_term(struct.unpack_from("<I", te, cur)[0]):
                    ws = cur + 4
                    break
            for cur in range(guid_add_off + 4, we, 4):
                if is_term(struct.unpack_from("<I", te, cur)[0]):
                    we = cur
                    break
            for cur in range(ws, we - 7, 4):
                pa = decode_adrp(struct.unpack_from("<I", te, cur)[0], te_to_va(cur))
                if not pa or pa[0] == rd1:
                    continue
                prd1, ppage1 = pa
                for dp in range(4, 24, 4):
                    if cur + dp > we:
                        break
                    pi2 = struct.unpack_from("<I", te, cur + dp)[0]
                    if is_term(pi2):
                        break
                    pad = decode_add64(pi2)
                    if pad and pad[0] == prd1 and pad[1] == prd1:
                        cand_va = ppage1 + pad[2]
                        if te_va_start < cand_va < te_va_end and cand_va != guid_va:
                            cand_off = cand_va - te_va_start
                            cand_phys = 0xA7000000 + te_off + cand_off
                            if (cand_phys & 7) == 0:
                                head = struct.unpack_from("<Q", te, cand_off)[0]
                                if (head & 0xFFFF0000) == 0x00010000:
                                    return cand_phys
                            if fallback == 0:
                                fallback = cand_phys
                        break
        return fallback

    sched_phys = find_proto(SCHED_INTF_GUID)
    dtb_phys = find_proto(SEC_DTB_GUID)
    return {
        "xblcore_te_phys": f"0x{te_phys:08X}",
        "sched_intf_phys": f"0x{sched_phys:08X}",
        "sec_dtb_phys": f"0x{dtb_phys:08X}",
        "compatible_with_pakala_sec_finder": te_phys == 0xA7001F38 and sched_phys != 0 and dtb_phys != 0,
    }


def synthesize_minimal_fdt() -> bytes:
    """Synthesize a clean 72-byte empty Flattened Device Tree (/ { };)."""
    struct_blk = struct.pack(">IIII", 1, 0, 2, 9)  # FDT_BEGIN_NODE "", FDT_END_NODE, FDT_END
    mem_rsv = struct.pack(">QQ", 0, 0)
    off_rsv = 40
    off_struct = off_rsv + len(mem_rsv)
    off_strings = off_struct + len(struct_blk)
    total_size = off_strings
    hdr = struct.pack(
        ">10I",
        0xD00DFEED,
        total_size,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        0,
        len(struct_blk),
    )
    fdt = hdr + mem_rsv + struct_blk
    assert len(fdt) == 72
    return fdt


def synthesize_minimal_acpi_dsdt() -> bytes:
    """Synthesize a minimal valid 36-byte open-source ACPI DSDT table header (zero AML payload)."""
    # Standard 36-byte EFI_ACPI_DESCRIPTION_HEADER:
    # Signature='DSDT', Length=36, Revision=2, Checksum=?, OemId='PABLFB',
    # OemTableId='PAKALA  ', OemRevision=1, CreatorId='PABL', CreatorRevision=1
    raw = bytearray(
        struct.pack(
            "<4sIBB6s8sI4sI",
            b"DSDT",
            36,
            2,
            0,
            b"PABLFB",
            b"PAKALA  ",
            1,
            b"PABL",
            1,
        )
    )
    raw[9] = (-sum(raw)) & 0xFF
    assert sum(raw) & 0xFF == 0
    return bytes(raw)


def extract_vendor_boot_dtb(vb_path: Path) -> tuple[bytes, dict]:
    vb = vb_path.read_bytes()
    if vb[:8] != b"VNDRBOOT":
        raise RuntimeError(f"{vb_path}: invalid VNDRBOOT magic {vb[:8]!r}")
    hdr_ver, page_sz, _, _, vram_sz = struct.unpack_from("<5I", vb, 8)
    hdr_sz, dtb_sz = struct.unpack_from("<II", vb, 28 + 2048 + 20)
    dtb_off = align_up(hdr_sz, page_sz) + align_up(vram_sz, page_sz)
    dtb_blob = vb[dtb_off : dtb_off + dtb_sz]
    magic, ts0 = struct.unpack_from(">II", dtb_blob, 0)
    if magic != 0xD00DFEED or ts0 == 0 or ts0 > len(dtb_blob):
        raise RuntimeError(f"{vb_path}: invalid first DTB header")
    dtb0 = dtb_blob[:ts0]

    reserved: dict[str, dict[str, str]] = {}
    rm_props: dict[str, dict[str, bytes]] = {}
    for full, pn, pv in parse_fdt_nodes(dtb0):
        if full.startswith("/reserved-memory/"):
            rm_props.setdefault(full, {})[pn] = pv
    for node_path, props in sorted(rm_props.items()):
        if "reg" in props and len(props["reg"]) >= 16:
            addr, length = struct.unpack_from(">QQ", props["reg"], 0)
            if any(k in node_path for k in ("hwfence", "ramoops", "trust_ui", "tz_merged", "xbl_ramdump")):
                reserved[node_path] = {
                    "addr": f"0x{addr:08X}",
                    "length": f"0x{length:08X}",
                    "end": f"0x{addr + length:08X}",
                }

    return dtb0, {
        "header_version": hdr_ver,
        "page_size": page_sz,
        "dtb_total_blob_size": dtb_sz,
        "first_dtb_size": len(dtb0),
        "first_dtb_sha256": sha256_bytes(dtb0),
        "key_reserved_memory": reserved,
    }


def inspect_xbl_config(xc_path: Path) -> dict:
    xc = xc_path.read_bytes()
    best_fdt = b""
    pos = 0
    while True:
        idx = xc.find(b"\xd0\x0d\xfe\xed", pos)
        if idx < 0:
            break
        if idx + 8 <= len(xc):
            ts = struct.unpack_from(">I", xc, idx + 4)[0]
            if 4096 <= ts <= len(xc) - idx and ts > len(best_fdt):
                best_fdt = xc[idx : idx + ts]
        pos = idx + 4
    if not best_fdt:
        return {"found": False}

    uefi_int: dict[str, str] = {}
    mem_nodes: dict[str, dict[str, bytes]] = {}
    for full, pn, pv in parse_fdt_nodes(best_fdt):
        if full.startswith("/soc/memorymap/memory@"):
            mem_nodes.setdefault(full, {})[pn] = pv
        elif full == "/sw/uefi/int_param" and len(pv) == 8:
            uefi_int[pn] = f"0x{struct.unpack('>Q', pv)[0]:X}"

    key_regions: dict[str, dict[str, str]] = {}
    for props in mem_nodes.values():
        lbl = props.get("mem-label", b"\x00").rstrip(b"\x00").decode("ascii", "replace")
        if lbl in ("Global_SYNC", "Display_Demura", "UEFI_FD", "DBI_Dump", "DXE_Heap", "Display_Reserved") and "reg" in props:
            addr, length = struct.unpack_from(">QQ", props["reg"], 0)
            key_regions[lbl] = {"addr": f"0x{addr:08X}", "length": f"0x{length:08X}"}

    return {
        "found": True,
        "fdt_size": len(best_fdt),
        "dload_cookie_addr": uefi_int.get("DloadCookieAddr"),
        "dram_clk_period_addr": uefi_int.get("DRAM_CLK_PERIOD_ADDR"),
        "key_memory_regions": key_regions,
    }


def lz4_legacy_decompress(blob: bytes) -> bytes:
    """Decompress an Android LZ4 Legacy stream (magic 0x184C2102) in pure Python."""
    if len(blob) < 8 or struct.unpack_from("<I", blob, 0)[0] != 0x184C2102:
        return b""
    out = bytearray()
    pos = 4
    while pos + 4 <= len(blob):
        blk_sz = struct.unpack_from("<I", blob, pos)[0]
        pos += 4
        if blk_sz == 0 or blk_sz == 0x184C2102 or pos + blk_sz > len(blob):
            break
        blk = blob[pos : pos + blk_sz]
        pos += blk_sz
        bp = 0
        while bp < len(blk):
            tok = blk[bp]
            bp += 1
            lit_len = tok >> 4
            if lit_len == 15:
                while bp < len(blk):
                    s = blk[bp]
                    bp += 1
                    lit_len += s
                    if s != 255:
                        break
            out.extend(blk[bp : bp + lit_len])
            bp += lit_len
            if bp >= len(blk):
                break
            off = struct.unpack_from("<H", blk, bp)[0]
            bp += 2
            if off == 0 or off > len(out):
                break
            match_len = (tok & 0x0F) + 4
            if (tok & 0x0F) == 15:
                while bp < len(blk):
                    s = blk[bp]
                    bp += 1
                    match_len += s
                    if s != 255:
                        break
            start = len(out) - off
            for i in range(match_len):
                out.append(out[start + i])
    return bytes(out)


def inspect_init_boot(ib_path: Path) -> dict:
    if not ib_path.is_file():
        return {"present": False}
    raw = ib_path.read_bytes()
    if raw[:8] != b"ANDROID!":
        return {"present": True, "valid_bootimg": False}
    ksize, rsize, _, hdr_sz = struct.unpack_from("<4I", raw, 8)
    page_sz = 4096
    roff = align_up(hdr_sz or page_sz, page_sz) + align_up(ksize, page_sz)
    ramdisk = raw[roff : roff + rsize]
    cpio = lz4_legacy_decompress(ramdisk)
    has_miprod = b"InjectMiProductMountEntries" in cpio
    return {
        "present": True,
        "ramdisk_compressed_size": len(ramdisk),
        "ramdisk_decompressed_size": len(cpio),
        "has_inject_miproduct_mount_entries": has_miprod,
        "note": (
            "HyperOS 4+ InjectMiProductMountEntries detected (OemPlatformLibXiaomi runtime AVB flag strip active)"
            if has_miprod
            else "HyperOS 3 init detected (no hardcoded InjectMiProductMountEntries AVB injection; OemPlatformLibXiaomi safely no-ops)"
        ),
    }


def inspect_stock_avb_chain(img_dir: Path) -> dict:
    """Compute stock AVB2 VerifiedBootHash (vbmeta + chained partitions) in pure Python."""
    vb_path = img_dir / "vbmeta.img"
    if not vb_path.is_file():
        return {"present": False}

    def extract_vbmeta_struct(p: Path, from_footer: bool) -> bytes:
        data = p.read_bytes()
        off = 0
        if from_footer:
            if len(data) < 64 or data[-64:-60] != b"AVBf":
                raise RuntimeError(f"{p.name}: missing AVBf footer")
            off, _ = struct.unpack_from(">QQ", data, len(data) - 64 + 20)
        if data[off : off + 4] != b"AVB0":
            raise RuntimeError(f"{p.name}: missing AVB0 header at 0x{off:X}")
        auth_sz, aux_sz = struct.unpack_from(">QQ", data, off + 12)
        total = 256 + auth_sz + aux_sz
        return data[off : off + total]

    root_vb = extract_vbmeta_struct(vb_path, from_footer=False)
    auth_sz, _aux_sz = struct.unpack_from(">QQ", root_vb, 12)
    desc_off, desc_sz = struct.unpack_from(">QQ", root_vb, 96)
    aux_start = 256 + auth_sz
    p = aux_start + desc_off
    end = p + desc_sz

    chain_parts: list[tuple[int, str]] = []
    props: dict[str, str] = {}
    while p + 16 <= end:
        tag, num_bytes_following = struct.unpack_from(">QQ", root_vb, p)
        body = root_vb[p + 16 : p + 16 + num_bytes_following]
        if tag == 4 and len(body) >= 76:  # AvbChainPartitionDescriptor (12B fields + 4B flags + 60B reserved)
            rol_loc, pname_len, _pubkey_len = struct.unpack_from(">III", body, 0)
            pname = body[76 : 76 + pname_len].decode("ascii", "replace")
            chain_parts.append((rol_loc, pname))
        elif tag == 0 and len(body) >= 16:  # AvbPropertyDescriptor
            klen, vlen = struct.unpack_from(">QQ", body, 0)
            k = body[16 : 16 + klen].decode("ascii", "replace")
            v = body[16 + klen + 1 : 16 + klen + 1 + vlen].decode("ascii", "replace")
            props[k] = v
        p += 16 + num_bytes_following

    blobs: list[tuple[str, bytes]] = [("vbmeta", root_vb)]
    for _, pname in chain_parts:
        part_img = img_dir / f"{pname}.img"
        if part_img.is_file():
            is_vbmeta_only = pname.startswith("vbmeta")
            blobs.append((pname, extract_vbmeta_struct(part_img, from_footer=not is_vbmeta_only)))

    concat = b"".join(b for _, b in blobs)
    return {
        "present": True,
        "digest_sha256": sha256_bytes(concat),
        "vbmeta_chain_size": len(concat),
        "segments": [{"partition": name, "vbmeta_bytes": len(b)} for name, b in blobs],
        "properties": props,
    }


# ---------------------------------------------------------------------------
# Main Bundle Extraction & Generation
# ---------------------------------------------------------------------------

def resolve_images_dir(firmware_dir: Path) -> Path:
    if (firmware_dir / "uefi.elf").is_file():
        return firmware_dir
    if (firmware_dir / "images" / "uefi.elf").is_file():
        return firmware_dir / "images"
    raise FileNotFoundError(
        f"Could not find uefi.elf under {firmware_dir} or {firmware_dir / 'images'}"
    )


def find_fallback_fontdxe(donor_dir: Path | None) -> tuple[Path, Path, str] | None:
    candidates: list[tuple[Path, str]] = []
    if donor_dir is not None:
        candidates.append((donor_dir, f"donor:{donor_dir}"))
    pakala_devs = ROOT / "src_overlay" / "Platforms" / "PakalaPkg" / "Device"
    for sibling in ("xiaomi-haotian", "nubia-rm10", "xiaomi-dada", "xiaomi-warsaw"):
        candidates.append((pakala_devs / sibling, f"repo_overlay:{sibling}"))

    for base, label in candidates:
        fdir = base / "Binaries" / "QcomPkg" / "Drivers" / "FontDxe"
        if not fdir.is_dir():
            fdir = base / "FontDxe"
        efi = fdir / "FontDxe.efi"
        depex = fdir / "FontDxe.depex"
        if efi.is_file() and depex.is_file():
            return efi, depex, label
    return None


def generate_inf_text(base_name: str, file_guid: str, has_depex: bool) -> str:
    bin_lines = []
    if has_depex:
        bin_lines.append(f"   DXE_DEPEX|{base_name}.depex|*")
    bin_lines.append(f"   PE32|{base_name}.efi|*")
    return (
        "[Defines]\n"
        "  INF_VERSION    = 0x0001001B\n"
        f"  BASE_NAME      = {base_name}\n"
        f"  FILE_GUID      = {file_guid.upper()}\n"
        "  MODULE_TYPE    = DXE_DRIVER\n"
        "  VERSION_STRING = 1.0\n"
        "  ENTRY_POINT    = EfiEntry\n\n"
        "[Binaries.AARCH64]\n"
        + "\n".join(bin_lines)
        + "\n\n[Depex]\n  TRUE\n"
    )


def extract_dada_bundle(
    firmware_dir: Path,
    out_dir: Path,
    device_spec: str = "sm8750/xiaomi-dada",
    font_source: str = "auto",
    acpi_source: str = "stub",
    donor_dir: Path | None = None,
    compare_overlay: bool = False,
) -> dict:
    cfg = device_config.load_device_spec(device_spec)
    vcfg = cfg["verify"]
    omitted_guids = {g.lower() for g in (vcfg.get("omitted_dxe_guids") or [])}
    required_raw_files = list(vcfg.get("required_raw_files") or [])

    img_dir = resolve_images_dir(firmware_dir)
    uefi_path = img_dir / "uefi.elf"
    vb_path = img_dir / "vendor_boot.img"
    xc_path = img_dir / "xbl_config.elf"

    uefi_raw = uefi_path.read_bytes()
    sec_info = verify_pakala_sec_finder(uefi_raw)
    if not sec_info["compatible_with_pakala_sec_finder"]:
        raise RuntimeError(f"SecProtocolFinder check failed: {sec_info}")

    entries = parse_fvs(uefi_raw, "outer")
    by_guid = {e["guid"]: e for e in entries}
    by_ui = {e["ui"]: e for e in entries if e["ui"]}

    bin_dir = out_dir / "Binaries"
    raw_dir = bin_dir / "RawFiles"
    acpi_dir = out_dir / "ACPI"
    dtb_android_dir = out_dir / "DeviceTreeBlob" / "Android"
    dtb_linux_dir = out_dir / "DeviceTreeBlob" / "Linux"
    for d in (raw_dir, acpi_dir, dtb_android_dir, dtb_linux_dir):
        d.mkdir(parents=True, exist_ok=True)

    dxe_dsc_lines = ["[Components.common]"]
    dxe_inc_lines: list[str] = []
    guid_to_pkg_inf: dict[str, str] = {}
    extracted_drivers: list[dict] = []
    missing_from_stock_rom: list[dict] = []
    all_applied_patches: dict[str, list[dict]] = {}

    for drv_name, guid, ui_aliases, rel_inf in DADA_QCOM_DXE_SPECS:
        guid_l = guid.lower()
        if guid_l in omitted_guids:
            continue

        ent = by_guid.get(guid_l)
        if ent is None:
            for alias in ui_aliases:
                if alias in by_ui:
                    ent = by_ui[alias]
                    break

        inf_abs = bin_dir / Path(rel_inf)
        mod_dir = inf_abs.parent
        base_name = inf_abs.stem

        if ent is None:
            if drv_name == "FontDxe":
                missing_from_stock_rom.append({
                    "component": "FontDxe",
                    "guid": FONTDXE_FILE_GUID,
                    "reason": "Xiaomi SM8750 stock uefi.elf omits QcomPkg/Drivers/FontDxe (needed by LinuxLoader DrawUI.c for HII 'sysfont2x'..'sysfont8x').",
                })
                if font_source == "strict":
                    continue
                fb = find_fallback_fontdxe(donor_dir)
                if fb is None:
                    if font_source == "donor":
                        raise FileNotFoundError("FontDxe not found in --donor-dir and absent from stock uefi.elf")
                    continue
                fb_efi, fb_depex, fb_src = fb
                mod_dir.mkdir(parents=True, exist_ok=True)
                efi_bytes = fb_efi.read_bytes()
                depex_bytes = fb_depex.read_bytes()
                (mod_dir / f"{base_name}.efi").write_bytes(efi_bytes)
                (mod_dir / f"{base_name}.depex").write_bytes(depex_bytes)
                inf_abs.write_text(generate_inf_text(base_name, guid_l, True), encoding="utf-8", newline="\n")
                pkg_rel = f"$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/{rel_inf}"
                dxe_dsc_lines.append(f"  {pkg_rel}")
                dxe_inc_lines.append(f"  INF {pkg_rel}")
                guid_to_pkg_inf[guid_l] = pkg_rel
                extracted_drivers.append({
                    "driver": drv_name,
                    "guid": guid_l,
                    "source": fb_src,
                    "self_contained_from_rom": False,
                    "efi_size": len(efi_bytes),
                    "efi_sha256": sha256_bytes(efi_bytes),
                })
                continue
            raise RuntimeError(f"Required Qcom DXE {drv_name} ({guid_l}) missing from {uefi_path}")

        pe = next((b for st, b in ent["sections"] if st == 0x10), None)
        depex = next((b for st, b in ent["sections"] if st == 0x13), None)
        if pe is None:
            raise RuntimeError(f"Qcom DXE {drv_name} ({guid_l}) has no PE32 section")

        unpatched_sha = sha256_bytes(pe)
        patched_pe, patch_records = apply_declarative_dxe_patches(drv_name, pe)
        if patch_records:
            all_applied_patches[drv_name] = patch_records

        mod_dir.mkdir(parents=True, exist_ok=True)
        (mod_dir / f"{base_name}.efi").write_bytes(patched_pe)
        if depex is not None:
            (mod_dir / f"{base_name}.depex").write_bytes(depex)
        inf_abs.write_text(
            generate_inf_text(base_name, ent["guid"], depex is not None),
            encoding="utf-8",
            newline="\n",
        )

        pkg_rel = f"$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/{rel_inf}"
        dxe_dsc_lines.append(f"  {pkg_rel}")
        dxe_inc_lines.append(f"  INF {pkg_rel}")
        guid_to_pkg_inf[ent["guid"]] = pkg_rel
        extracted_drivers.append({
            "driver": drv_name,
            "guid": ent["guid"],
            "ui": ent["ui"],
            "source": "uefi.elf",
            "self_contained_from_rom": True,
            "efi_size": len(patched_pe),
            "unpatched_sha256": unpatched_sha,
            "patched_sha256": sha256_bytes(patched_pe),
            "pdb": ent["pdb"],
            "patch_count": len(patch_records),
        })

    dxe_inc_lines.append("  # GlinkDxe omitted post-ABL ExitBootServices")

    # 2. Extract FREEFORM RawFiles from uefi.elf (outer uefiplat.cfg + inner FREEFORM assets)
    raw_fdf_entries: list[tuple[str, str]] = []
    extracted_raw_names: set[str] = set()
    for ent in entries:
        if ent["type"] == 0x02 and ent["ui"]:
            ui = ent["ui"]
            raw_b = next((b for st, b in ent["sections"] if st == 0x19), None)
            if raw_b is None:
                continue
            if ui == "uefiplat.cfg":
                (raw_dir / ui).write_bytes(raw_b)
                extracted_raw_names.add(ui)
            elif ent["where"] == "inner" and (
                ui.startswith("Panel_")
                or ui.startswith("sprconfig_")
                or ui in ("BDS_Menu.cfg", "SecParti.cfg", "logo1.bmp", "PanelSimConfig.csv", "uefipil.cfg")
            ):
                (raw_dir / ui).write_bytes(raw_b)
                extracted_raw_names.add(ui)
                raw_fdf_entries.append((ent["guid"].upper(), ui))

    if "uefiplat.cfg" not in extracted_raw_names:
        raise RuntimeError("uefi.elf: missing outer uefiplat.cfg")
    missing_req_raw = [r for r in required_raw_files if r not in extracted_raw_names]
    if missing_req_raw:
        raise RuntimeError(f"uefi.elf: missing required_raw_files {missing_req_raw}")

    for fg, ui in raw_fdf_entries:
        dxe_inc_lines.append(
            f"  FILE FREEFORM = {fg} {{\n"
            f"    SECTION UI = \"{ui}\"\n"
            f"    SECTION RAW = $(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/RawFiles/{ui}\n"
            f"  }}"
        )

    # 3. Generate APRIORI.inc from stock APRIORI order (injecting FontDxe right after HiiDatabaseDxe if present)
    apr_ent = by_guid.get(APRIORI_DXE_GUID)
    if apr_ent is None:
        raise RuntimeError("uefi.elf: missing DXE APRIORI FFS")
    apr_raw = next(b for st, b in apr_ent["sections"] if st == 0x19)
    apr_lines = ["APRIORI DXE {"]
    font_pkg_inf = guid_to_pkg_inf.get(FONTDXE_FILE_GUID)
    seen_apr_infs: set[str] = set()
    for i in range(0, len(apr_raw), 16):
        ag = str(uuid.UUID(bytes_le=apr_raw[i : i + 16])).lower()
        if ag in omitted_guids:
            apr_lines.append("  # GlinkDxe omitted post-ABL ExitBootServices")
            continue
        stock_ent = by_guid.get(ag)
        stock_ui = stock_ent["ui"] if stock_ent else ""
        mapped_inf: str | None = None
        if ag in guid_to_pkg_inf:
            mapped_inf = guid_to_pkg_inf[ag]
        elif stock_ui in OPEN_SOURCE_APRIORI_BY_UI:
            mapped_inf = OPEN_SOURCE_APRIORI_BY_UI[stock_ui]

        if mapped_inf and mapped_inf not in seen_apr_infs:
            apr_lines.append(f"  INF {mapped_inf}")
            seen_apr_infs.add(mapped_inf)
            if mapped_inf == "ArmPkg/Drivers/TimerDxe/TimerDxe.inf":
                ram_inf = "AndromedaPkg/Driver/RamPartitionDxe/RamPartitionDxe.inf"
                apr_lines.append(f"  INF {ram_inf}")
                seen_apr_infs.add(ram_inf)
            elif mapped_inf == "MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf" and font_pkg_inf:
                apr_lines.append(f"  INF {font_pkg_inf}")
                seen_apr_infs.add(font_pkg_inf)
    apr_lines.append("}")

    (out_dir / "DXE.dsc.inc").write_text("\n".join(dxe_dsc_lines) + "\n", encoding="utf-8", newline="\n")
    (out_dir / "DXE.inc").write_text("\n".join(dxe_inc_lines) + "\n", encoding="utf-8", newline="\n")
    (out_dir / "APRIORI.inc").write_text("\n".join(apr_lines) + "\n", encoding="utf-8", newline="\n")

    # 4. ACPI/DSDT.aml (absent from Android stock uefi.elf)
    has_stock_acpi = ACPI_TABLES_FFS_GUID in by_guid
    if not has_stock_acpi:
        missing_from_stock_rom.append({
            "component": "ACPI/DSDT.aml",
            "guid": ACPI_TABLES_FFS_GUID,
            "reason": "Xiaomi Android stock uefi.elf contains no ACPI tables; PakalaPkg/Include/ACPI.inc requires Device/<target>/ACPI/DSDT.aml.",
        })
    if acpi_source == "stub":
        dsdt_bytes = synthesize_minimal_acpi_dsdt()
        dsdt_origin = "synthesized_open_source_36b_stub"
    else:
        donor_dsdt = (
            (donor_dir / "ACPI" / "DSDT.aml")
            if donor_dir is not None
            else (ROOT / "src_overlay" / "Platforms" / "PakalaPkg" / "Device" / "xiaomi-dada" / "ACPI" / "DSDT.aml")
        )
        dsdt_bytes = donor_dsdt.read_bytes()
        dsdt_origin = f"donor:{donor_dsdt}"
    (acpi_dir / "DSDT.aml").write_bytes(dsdt_bytes)

    # 5. DeviceTreeBlob (Android DTB from vendor_boot.img + synthesized 72B Linux empty FDT)
    dtb_info = {}
    if vb_path.is_file():
        dtb0, dtb_info = extract_vendor_boot_dtb(vb_path)
        (dtb_android_dir / "android-dada.dtb").write_bytes(dtb0)
    (dtb_linux_dir / "linux-dada.dtb").write_bytes(synthesize_minimal_fdt())

    xc_info = inspect_xbl_config(xc_path) if xc_path.is_file() else {"found": False}
    ib_info = inspect_init_boot(img_dir / "init_boot.img")
    avb_info = inspect_stock_avb_chain(img_dir)

    # Compare resolved patch offsets against config/devices/sm8750/xiaomi-dada.json static verify table
    cfg_patches = vcfg.get("dxe_binary_patches") or {}
    offset_drift_vs_profile: dict[str, dict] = {}
    resolved_verify_patches: dict[str, list[list[str]]] = {}
    for drv_name, recs in all_applied_patches.items():
        res_pairs = [[r["offset"], r["patch_hex"]] for r in recs]
        resolved_verify_patches[drv_name] = res_pairs
        prof_pairs = cfg_patches.get(drv_name, [])
        norm_res = [(int(o, 0), h.lower()) for o, h in res_pairs]
        norm_prof = [(int(o, 0), h.lower()) for o, h in prof_pairs]
        if norm_res != norm_prof:
            offset_drift_vs_profile[drv_name] = {
                "extracted_firmware_patches": res_pairs,
                "device_json_static_patches": prof_pairs,
            }

    overlay_comparison = None
    if compare_overlay:
        ov_dir = ROOT / "src_overlay" / "Platforms" / cfg["package"] / "Device" / cfg["device"]
        ov_raw_dir = ov_dir / "Binaries" / "RawFiles"
        ov_raw_names = {p.name for p in ov_raw_dir.iterdir() if p.is_file()} if ov_raw_dir.is_dir() else set()
        overlay_comparison = {
            "overlay_raw_count": len(ov_raw_names),
            "extracted_raw_count": len(extracted_raw_names),
            "raw_files_in_overlay_missing_in_rom": sorted(ov_raw_names - extracted_raw_names),
            "raw_files_in_rom_missing_in_overlay": sorted(extracted_raw_names - ov_raw_names),
            "patched_dxe_offset_drift_drivers": sorted(offset_drift_vs_profile.keys()),
        }

    report = {
        "device_spec": device_spec,
        "firmware_images_dir": str(img_dir.name),
        "input_hashes": {
            "uefi.elf": {"size": len(uefi_raw), "sha256": sha256_bytes(uefi_raw)},
            "vendor_boot.img": (
                {"size": vb_path.stat().st_size, "sha256": sha256_bytes(vb_path.read_bytes())}
                if vb_path.is_file()
                else None
            ),
            "xbl_config.elf": (
                {"size": xc_path.stat().st_size, "sha256": sha256_bytes(xc_path.read_bytes())}
                if xc_path.is_file()
                else None
            ),
        },
        "sec_protocol_finder": sec_info,
        "xbl_config": xc_info,
        "vendor_boot_dtb": dtb_info,
        "init_boot": ib_info,
        "stock_avb_vbh": avb_info,
        "extraction_summary": {
            "ffs_total_entries": len(entries),
            "extracted_dxe_count": len(extracted_drivers),
            "self_contained_rom_dxe_count": sum(1 for d in extracted_drivers if d["self_contained_from_rom"]),
            "patched_dxe_count": len(all_applied_patches),
            "extracted_raw_files_count": len(extracted_raw_names),
            "acpi_dsdt_origin": dsdt_origin,
            "font_source_mode": font_source,
        },
        "missing_from_stock_rom": missing_from_stock_rom,
        "declarative_dxe_patches": all_applied_patches,
        "resolved_dxe_binary_patches": resolved_verify_patches,
        "offset_drift_vs_device_json": offset_drift_vs_profile,
        "overlay_comparison": overlay_comparison,
    }
    (out_dir / "extraction_report.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--firmware-dir",
        required=True,
        help="Path to local dada stock Fastboot ROM root or its images/ directory",
    )
    parser.add_argument(
        "--out-dir",
        default=str(ROOT / "extracted_dada"),
        help="Destination directory for extracted Binaries/, ACPI/, DeviceTreeBlob/, and *.inc",
    )
    parser.add_argument(
        "--device-spec",
        default="sm8750/xiaomi-dada",
        help="Target device profile spec (default: sm8750/xiaomi-dada)",
    )
    parser.add_argument(
        "--font-source",
        choices=("auto", "donor", "strict"),
        default="auto",
        help=(
            "Handling for FontDxe when absent from stock uefi.elf: "
            "'strict' uses zero external fallbacks (pure single-ROM compliance audit); "
            "'auto' uses donor/workspace fallback if available; 'donor' requires --donor-dir"
        ),
    )
    parser.add_argument(
        "--acpi-source",
        choices=("stub", "donor"),
        default="stub",
        help="Synthesize a clean 36-byte open-source ACPI DSDT stub ('stub') or copy from donor ('donor')",
    )
    parser.add_argument(
        "--donor-dir",
        default="",
        help="Optional donor device directory providing fallback FontDxe / DSDT.aml",
    )
    parser.add_argument(
        "--compare-overlay",
        action="store_true",
        help="Compare extracted RawFiles and resolved patch offsets against current src_overlay device directory",
    )
    args = parser.parse_args(argv)

    donor = Path(args.donor_dir) if args.donor_dir.strip() else None
    report = extract_dada_bundle(
        firmware_dir=Path(args.firmware_dir),
        out_dir=Path(args.out_dir),
        device_spec=args.device_spec,
        font_source=args.font_source,
        acpi_source=args.acpi_source,
        donor_dir=donor,
        compare_overlay=args.compare_overlay,
    )

    summary = report["extraction_summary"]
    drift = report["offset_drift_vs_device_json"]
    missing = report["missing_from_stock_rom"]
    print(
        f"[extract_dada_dxe] Extracted {summary['extracted_dxe_count']} DXEs "
        f"({summary['self_contained_rom_dxe_count']} from stock uefi.elf, "
        f"{summary['patched_dxe_count']} declaratively patched) and "
        f"{summary['extracted_raw_files_count']} RawFiles -> {args.out_dir}"
    )
    if missing:
        print(f"[extract_dada_dxe] Non-self-contained items absent from stock ROM ({len(missing)}):")
        for item in missing:
            print(f"  - {item['component']}: {item['reason']}")
    if drift:
        print(
            f"[extract_dada_dxe] Firmware version offset drift detected vs {args.device_spec} static JSON "
            f"in {len(drift)} drivers: {', '.join(sorted(drift.keys()))}"
        )
    print(f"[extract_dada_dxe] Report written to: {Path(args.out_dir) / 'extraction_report.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
