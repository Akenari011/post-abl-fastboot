#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
"""Strict configuration-driven DXE extractor and patcher for Xiaomi 12S (mayfly / L3S).

Extracts Qualcomm/OEM UEFI DXE binaries (.efi + .depex), FREEFORM RawFiles, and
Cape SoC kernel DTB from the locked baseline stock factory firmware declared in
config/devices/sm8475/xiaomi-mayfly.json, applies binary patches strictly at the
configured offsets (with zero heuristic cross-version probing), synthesizes the
open-source 36-byte ACPI DSDT stub and 72-byte minimal Linux FDT, and supports
untracked local middleware caching under extracted/<soc>/<device>/ to skip
repeated extraction across builds.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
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
import firmware_archive  # noqa: E402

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
GZIP_CUSTOM_DECOMPRESS_GUID = "1d301fe9-be79-4353-91c2-d23bc959ae0c"
APRIORI_DXE_GUID = "fc510ee7-ffdc-11d4-bd41-0080c73c8881"
FONTDXE_STOCK_GUID = "ed15ffd5-bc96-4107-9118-95366600188e"
GLINKDXE_GUID = "7942a7eb-b7d5-4e2e-b908-831e4de55b58"
DISPLAYDXE_GUID = "4138022f-06c7-4f79-9c94-7e33b511a4e7"
FEATUREENABLERDXE_GUID = "1c04f529-0612-4319-9315-b2e75c16810a"
OPEN_SOURCE_FONTDXE_INF = "AndromedaPkg/Driver/FontDxe/FontDxe.inf"
OPEN_SOURCE_SIMPLEFBDXE_INF = "AndromedaPkg/Driver/SimpleFbDxe/SimpleFbDxe.inf"
STAMP_FILENAME = ".extract_stamp.json"

# Exact 62 stock Qualcomm DXE drivers used by mayfly from FACTORY-MAYFLY-22.06.22_12.0 uefi.elf
# (closed-source FontDxe is intentionally omitted and replaced by open-source
# AndromedaPkg/Driver/FontDxe/FontDxe.inf; GlinkDxe, DisplayDxe, and FeatureEnablerDxe
# are omitted post-ABL):
# (canonical_driver_name, FILE_GUID, relative_inf_path)
MAYFLY_STOCK_QCOM_DXE_SPECS: list[tuple[str, str, str]] = [
    ("EnvDxe", "90a49afd-422f-08ae-9611-e788d3804845", "QcomPkg/Drivers/EnvDxe/EnvDxe.inf"),
    ("QcomWDogDxe", "040e1e61-0afb-411b-9ec9-00f3fc59cc13", "QcomPkg/Drivers/QcomWDogDxe/QcomWDogDxe.inf"),
    ("SmemDxe", "f541d663-4a48-40aa-aabf-ff158ccae34c", "QcomPkg/Drivers/SmemDxe/SmemDxe.inf"),
    ("DALSYSDxe", "8e9bd160-b184-11df-94e2-0800200c9a66", "QcomPkg/Drivers/DALSYSDxe/DALSys.inf"),
    ("HWIODxe", "af9763a2-033b-4109-8e17-56a98d380c92", "QcomPkg/Drivers/HWIODxe/HWIODxeDriver.inf"),
    ("ChipInfoDxe", "10e193df-9966-44e7-b17c-59dd831e20fc", "QcomPkg/Drivers/ChipInfoDxe/ChipInfo.inf"),
    ("PlatformInfoDxe", "b105211b-bbbd-4add-a3b0-d1cf4a52154c", "QcomPkg/Drivers/PlatformInfoDxe/PlatformInfoDxeDriver.inf"),
    ("HALIOMMUDxe", "9a00771f-36d4-4dd5-8916-c48ed9b16b86", "QcomPkg/Drivers/HALIOMMUDxe/HALIOMMU.inf"),
    ("ULogDxe", "e43128a8-8692-42b6-8afa-676158578d18", "QcomPkg/Drivers/ULogDxe/ULogDxe.inf"),
    ("IPCCDxe", "42031f68-1f0b-429b-93f1-0eb0cf89ddbf", "QcomPkg/Drivers/IPCCDxe/IPCCDxe.inf"),
    ("CmdDbDxe", "aba01ff8-2ccb-4e12-8b2e-cd3f4a742993", "QcomPkg/Drivers/CmdDbDxe/CmdDbDxe.inf"),
    ("PwrUtilsDxe", "0401b830-bff9-44a2-a5f6-95734a33c017", "QcomPkg/Drivers/PwrUtilsDxe/PwrUtilsDxe.inf"),
    ("NpaDxe", "cb29f4d1-7f37-4692-a416-93e82e219711", "QcomPkg/Drivers/NpaDxe/NpaDxe.inf"),
    ("RpmhDxe", "cb29f4d1-7f37-4692-a416-93e82e219766", "QcomPkg/Drivers/RpmhDxe/RpmhDxe.inf"),
    ("VcsDxe", "8bd3b475-401a-4b0b-9315-edee61a1eae5", "QcomPkg/Drivers/VcsDxe/VcsDxe.inf"),
    ("ClockDxe", "4db5dea6-5302-4d1a-8a82-677a683b0d29", "QcomPkg/Drivers/ClockDxe/ClockDxe.inf"),
    ("ICBDxe", "5824f9de-17d2-4b1f-a5fe-5eb77fa53093", "QcomPkg/Drivers/ICBDxe/ICBDxe.inf"),
    ("ShmBridgeDxeLA", "9c1eb71f-dd6c-4ed5-9f6a-5cc0ca789f16", "QcomPkg/Drivers/ShmBridgeDxeLA/ShmBridgeDxeLA.inf"),
    ("ScmDxeLA", "4b4973ee-401b-4f36-a6a9-533dfccdfc33", "QcomPkg/Drivers/ScmDxeLA/ScmDxeLA.inf"),
    ("TLMMDxe", "8681cc5a-0df6-441e-b4b8-e915c538f067", "QcomPkg/Drivers/TLMMDxe/DALTLMM.inf"),
    ("I2CDxe", "04de8591-d2b3-4077-bbbe-b12070094eb6", "QcomPkg/Drivers/I2CDxe/I2C.inf"),
    ("SPMIDxe", "2a7b4bef-80cd-49e1-b473-374ba4d673fc", "QcomPkg/Drivers/SPMIDxe/SPMIDxe.inf"),
    ("ResetRuntimeDxe", "3ae17db7-3cc5-4b89-9304-9549211057ef", "QcomPkg/Drivers/ResetRuntimeDxe/ResetRuntimeDxe.inf"),
    ("PmicDxe", "5776232e-082d-4b75-9a0e-fe1d13f7a5d9", "QcomPkg/Drivers/PmicDxe/PmicDxe.inf"),
    ("DiskIoDxe", "6b38f7b4-ad98-40e9-9093-aca2b5a253c4", "QcomPkg/Drivers/DiskIoDxe/DiskIoDxe.inf"),
    ("PartitionDxe", "1fa1f39e-feff-4aae-bd7b-38a070a3b609", "QcomPkg/Drivers/PartitionDxe/PartitionDxe.inf"),
    ("SdccDxe", "f10f76db-42c1-533f-34a8-69be24653110", "QcomPkg/Drivers/SdccDxe/SdccDxe.inf"),
    ("UFSDxe", "0d35cd8e-97ea-4f9a-96af-0f0d89f76567", "QcomPkg/Drivers/UFSDxe/UFSDxe.inf"),
    ("TzDxeLA", "cf6dfc66-14ab-4e13-84db-9c02912d1404", "QcomPkg/Drivers/TzDxeLA/TzDxeLA.inf"),
    ("DDRInfoDxe", "7db0793a-4402-4be1-906e-d0fabad2707e", "QcomPkg/Drivers/DDRInfoDxe/DDRInfoDxe.inf"),
    ("TsensDxe", "f09ad92e-485c-9cdb-3e05-3385c38f94cc", "QcomPkg/Drivers/TsensDxe/TsensDxe.inf"),
    ("FvUtilsDxe", "e2534a24-1d9a-4a54-aaec-be8836d0f45d", "QcomPkg/Drivers/FvUtilsDxe/FvDxe.inf"),
    ("PILProxyDxe", "8cf9c920-d5e6-4dac-bef9-6e6a4eec7add", "QcomPkg/Drivers/PILProxyDxe/PILProxyDxe.inf"),
    ("PILDxe", "1d317734-4083-47c6-83ea-e3a42f2a6bff", "QcomPkg/Drivers/PILDxe/PILDxe.inf"),
    ("SPSSDxe", "5d787b6c-6254-43f5-a7a8-cb25329cf97e", "QcomPkg/Drivers/SPSSDxe/SPSSDxe.inf"),
    ("EmbeddedMonotonicCounter", "37795ba0-e1cf-4ed5-bd8b-16df6bcb1e1a", "QcomPkg/Drivers/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf"),
    ("SPIDxe", "7a32bd23-f735-4f57-aa1a-447d2fe3be0d", "QcomPkg/Drivers/SPIDxe/SPI.inf"),
    ("PmicGlinkDxe", "6d4a9cf7-cc0c-42b0-aa89-f6a6a8d99273", "QcomPkg/Drivers/PmicGlinkDxe/PmicGlinkDxe.inf"),
    ("UsbPwrCtrlDxe", "11faed4c-b21f-4d88-8e48-c4c28a1e50df", "QcomPkg/Drivers/UsbPwrCtrlDxe/UsbPwrCtrlDxe.inf"),
    ("QcomChargerDxeLA", "4bce7f36-428e-4393-99e3-7e0844404dba", "QcomPkg/Drivers/QcomChargerDxeLA/QcomChargerDxeLA.inf"),
    ("ChargerExDxe", "2e3042f3-2bb9-463f-8866-56d75b7c4ab0", "QcomPkg/Drivers/ChargerExDxe/ChargerExDxe.inf"),
    ("UsbfnDwc3Dxe", "94f8a6a7-dc34-4101-88c1-99179cceae83", "QcomPkg/Drivers/UsbfnDwc3Dxe/UsbfnDwc3Dxe.inf"),
    ("XhciPciEmulationDxe", "beb12bee-f6e1-11e1-9fb8-6c626de4aeb1", "QcomPkg/Drivers/XhciPciEmulationDxe/XhciPciEmulation.inf"),
    ("XhciDxe", "b7f50e91-a759-412c-ade4-dcd03e7f7c28", "QcomPkg/Drivers/XhciDxe/XhciDxe.inf"),
    ("UsbBusDxe", "240612b7-a063-11d4-9a3a-0090273fc14d", "QcomPkg/Drivers/UsbBusDxe/UsbBusDxe.inf"),
    ("UsbMassStorageDxe", "9fb4b4a7-42c0-4bcd-8540-9bcc6711f83e", "QcomPkg/Drivers/UsbMassStorageDxe/UsbMassStorageDxe.inf"),
    ("UsbMsdDxe", "5af77f10-90df-4e7e-8325-a17ec09d5443", "QcomPkg/Drivers/UsbMsdDxe/UsbMsdDxe.inf"),
    ("UsbConfigDxe", "cd823a4d-7dec-4531-ae5d-4134fa4127b8", "QcomPkg/Drivers/UsbConfigDxe/UsbConfigDxe.inf"),
    ("UsbInitDxe", "0a134f0e-075e-40b3-9c63-3b3906804663", "QcomPkg/Drivers/UsbInitDxe/UsbInitDxe.inf"),
    ("UsbDeviceDxe", "3299a266-15f0-4346-8318-716336736d3e", "QcomPkg/Drivers/UsbDeviceDxe/UsbDeviceDxe.inf"),
    ("ButtonsDxe", "5bd181db-0487-4f1a-ae73-820e165611b3", "QcomPkg/Drivers/ButtonsDxe/ButtonsDxe.inf"),
    ("UCDxe", "5f0937cd-73f9-445e-b320-bb6fd5d3cbde", "QcomPkg/Drivers/UCDxe/UCDxe.inf"),
    ("RNGDxe", "b0d3689e-11f8-43c6-8ece-023a29cec35b", "QcomPkg/Drivers/RNGDxe/RngDxe.inf"),
    ("SimpleTextInOutSerialDxe", "857a8741-0eec-43bd-9482-27d14ed47d72", "QcomPkg/Drivers/SimpleTextInOutSerialDxe/SimpleTextInOutSerial.inf"),
    ("ASN1X509Dxe", "c2f9a4f5-f7b4-43e7-ba99-5ea804cc103a", "QcomPkg/Drivers/ASN1X509Dxe/ASN1X509Dxe.inf"),
    ("SecRSADxe", "32c71e68-83a8-46ed-aed1-094e71b12057", "QcomPkg/Drivers/SecRSADxe/SecRSADxe.inf"),
    ("VerifiedBootDxe", "a25f5839-4d55-428f-8f0b-5ce1d565f53e", "QcomPkg/Drivers/VerifiedBootDxe/VerifiedBootDxe.inf"),
    ("ParserDxe", "4a568b8a-4d9d-4984-9c75-cee33698e451", "QcomPkg/Drivers/ParserDxe/ParserDxe.inf"),
    ("SerialPortDxe", "84cc57f6-38be-4acf-9752-73d1e23f793f", "QcomPkg/Drivers/SerialPortDxe/SerialPortDxe.inf"),
    ("CPRDxe", "1b52138d-3fa3-4e50-b958-20887353f809", "QcomPkg/Drivers/CPRDxe/CPRDxe.inf"),
    ("GpiDxe", "569ea0de-b557-4043-84cf-01103fe516e5", "QcomPkg/Drivers/GpiDxe/GpiDxe.inf"),
    ("LimitsDxe", "f09ad92e-4e91-490f-ab99-e69939b840b2", "QcomPkg/Drivers/LimitsDxe/LimitsDxe.inf"),
]

OPEN_SOURCE_APRIORI_BY_UI: dict[str, str] = {
    "DxeCore": "MdeModulePkg/Core/Dxe/DxeMain.inf",
    "PCD": "MdeModulePkg/Universal/PCD/Dxe/Pcd.inf",
    "ReportStatusCodeRouterRuntimeDxe": "MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf",
    "RscRtDxe": "MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf",
    "StatusCodeHandlerRuntimeDxe": "MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf",
    "SCHandlerRtDxe": "MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf",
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
    "FontDxe": OPEN_SOURCE_FONTDXE_INF,
    "QcomBds": "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf",
    "BdsDxe": "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf",
    "ConPlatformDxe": "MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf",
    "ConSplitterDxe": "MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf",
    "GraphicsConsoleDxe": "MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf",
}


class BaselineMismatchError(RuntimeError):
    """Raised when the supplied local firmware does not match the device profile's locked baseline."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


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
                dec = lzma.decompress(payload)
                parse_sections(dec, fv_collector, "inner")
            elif g == GZIP_CUSTOM_DECOMPRESS_GUID and payload:
                dec = gzip.decompress(payload)
                parse_sections(dec, fv_collector, "inner")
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
                    entries.append({
                        "where": w,
                        "fv_guid": fv_guid,
                        "guid": fguid,
                        "type": ftype,
                        "type_name": FTYPES.get(ftype, f"0x{ftype:02x}"),
                        "size": fsz,
                        "ui": ui,
                        "sections": secs,
                    })
                ffs_off = align_up(ffs_off + fsz, 8)
            pos = fv_end

    _collect(buf, where)
    return entries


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
            if rtype == 10:
                for b in range(8):
                    covered_rvas.add(page_rva + roff + b)
            elif rtype != 0:
                for b in range(4):
                    covered_rvas.add(page_rva + roff + b)
        pos += blk_sz
    return covered_rvas


def apply_strict_configured_patches(
    drv_name: str,
    pe_bytes: bytes,
    patch_specs: list[list[str]],
    expected_patched_sha256: str | None,
    baseline_version: str,
) -> tuple[bytes, list[dict]]:
    """Apply binary patches strictly at configured offsets and enforce locked baseline SHA-256."""
    if not patch_specs:
        return pe_bytes, []

    secs = parse_pe_sections(pe_bytes)
    relocs = parse_pe_relocs(pe_bytes)
    buf = bytearray(pe_bytes)
    records: list[dict] = []

    for off_raw, patch_hex in patch_specs:
        off = device_config.parse_int(off_raw)
        patch = bytes.fromhex(patch_hex)
        if off < 0 or off + len(patch) > len(buf):
            raise BaselineMismatchError(
                f"{drv_name}.efi: configured patch offset 0x{off:X} (+{len(patch)}B) out of bounds "
                f"(size=0x{len(buf):X}); requires stock firmware {baseline_version}"
            )
        rva = raw_to_rva(secs, off)
        collisions = [hex(r) for r in range(rva, rva + len(patch)) if r in relocs]
        if collisions:
            raise BaselineMismatchError(
                f"{drv_name}.efi: PE .reloc collision at configured offset 0x{off:X} ({collisions[:4]}); "
                f"requires stock firmware {baseline_version}"
            )
        orig = bytes(buf[off : off + len(patch)])
        buf[off : off + len(patch)] = patch
        records.append({
            "offset": f"0x{off:05X}",
            "orig_hex": orig.hex(),
            "patch_hex": patch.hex(),
        })

    out_bytes = bytes(buf)
    actual_sha = sha256_bytes(out_bytes)
    if expected_patched_sha256 and actual_sha != expected_patched_sha256.lower():
        raise BaselineMismatchError(
            f"{drv_name}.efi: post-patch SHA-256 mismatch against locked baseline {baseline_version} "
            f"(got {actual_sha}, expected {expected_patched_sha256.lower()}). "
            f"Cross-version heuristic patching is intentionally disabled; please supply unmodified "
            f"stock firmware {baseline_version}."
        )
    return out_bytes, records


def synthesize_minimal_fdt() -> bytes:
    """Synthesize a clean 72-byte empty Flattened Device Tree (/ { };)."""
    struct_blk = struct.pack(">IIII", 1, 0, 2, 9)
    mem_rsv = struct.pack(">QQ", 0, 0)
    off_rsv = 40
    off_struct = off_rsv + len(mem_rsv)
    off_strings = off_struct + len(struct_blk)
    hdr = struct.pack(
        ">10I",
        0xD00DFEED,
        off_strings,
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
    """Synthesize a minimal valid 36-byte open-source ACPI DSDT table header stub."""
    raw = bytearray(
        struct.pack(
            "<4sIBB6s8sI4sI",
            b"DSDT",
            36,
            2,
            0,
            b"PABLFB",
            b"WAIPIO  ",
            1,
            b"PABL",
            1,
        )
    )
    raw[9] = (-sum(raw)) & 0xFF
    assert (sum(raw) & 0xFF) == 0
    return bytes(raw)


def parse_fdt_root_strings(dtb: bytes) -> dict[str, list[str]]:
    """Parse string-list properties ('model', 'compatible') on the FDT root node ('/')."""
    if len(dtb) < 40:
        return {}
    magic, total_sz, off_struct, off_strings, _, _, _, _, _, sz_struct = struct.unpack_from(
        ">10I", dtb, 0
    )
    if magic != 0xD00DFEED or total_sz > len(dtb) or off_struct + sz_struct > len(dtb):
        return {}
    props: dict[str, list[str]] = {}
    p = off_struct
    end = off_struct + sz_struct
    depth = 0
    while p + 4 <= end:
        tok = struct.unpack_from(">I", dtb, p)[0]
        p += 4
        if tok == 1:  # FDT_BEGIN_NODE
            nul = dtb.find(b"\x00", p, end)
            if nul < 0:
                break
            p = align_up(nul + 1, 4)
            depth += 1
            if depth > 1:
                break
        elif tok == 2:  # FDT_END_NODE
            break
        elif tok == 3:  # FDT_PROP
            if p + 8 > end:
                break
            plen, nameoff = struct.unpack_from(">II", dtb, p)
            p += 8
            pval = dtb[p : p + plen]
            p = align_up(p + plen, 4)
            if depth == 1 and off_strings + nameoff < len(dtb):
                snul = dtb.find(b"\x00", off_strings + nameoff)
                if snul >= 0:
                    pname = dtb[off_strings + nameoff : snul].decode("ascii", "replace")
                    if pname in ("model", "compatible"):
                        props[pname] = [
                            s.decode("ascii", "replace")
                            for s in pval.rstrip(b"\x00").split(b"\x00")
                            if s
                        ]
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            break
        else:
            break
    return props


def extract_vendor_boot_target_dtb(
    vb: bytes,
    target_model: str | None,
    expected_dtb_sha256: str | None,
    baseline_version: str,
    source_label: str = "vendor_boot.img",
) -> bytes:
    """Extract the target SoC DTB from vendor_boot.img's concatenated DTB payload."""
    if vb[:8] != b"VNDRBOOT":
        raise RuntimeError(f"{source_label}: invalid VNDRBOOT magic {vb[:8]!r}")
    _, page_sz, _, _, vram_sz = struct.unpack_from("<5I", vb, 8)
    hdr_sz, dtb_sz = struct.unpack_from("<II", vb, 28 + 2048 + 20)
    dtb_off = align_up(hdr_sz, page_sz) + align_up(vram_sz, page_sz)
    dtb_blob = vb[dtb_off : dtb_off + dtb_sz]

    dtbs: list[tuple[bytes, dict[str, list[str]]]] = []
    pos = 0
    while pos + 8 <= len(dtb_blob):
        magic, ts = struct.unpack_from(">II", dtb_blob, pos)
        if magic != 0xD00DFEED or ts == 0 or pos + ts > len(dtb_blob):
            break
        one = dtb_blob[pos : pos + ts]
        dtbs.append((one, parse_fdt_root_strings(one)))
        pos += ts

    if not dtbs:
        raise RuntimeError(f"{source_label}: no valid FDT headers found in DTB payload")

    selected: bytes | None = None
    if target_model:
        for one, props in dtbs:
            if target_model in props.get("model", []):
                selected = one
                break
        if selected is None:
            found_models = [props.get("model", [""])[0] for _, props in dtbs]
            raise BaselineMismatchError(
                f"{source_label}: target DTB model {target_model!r} not found among "
                f"{found_models}; requires stock firmware {baseline_version}"
            )
    else:
        selected = dtbs[0][0]

    actual_sha = sha256_bytes(selected)
    if expected_dtb_sha256 and actual_sha != expected_dtb_sha256.lower():
        raise BaselineMismatchError(
            f"{source_label}: extracted DTB SHA-256 mismatch against locked baseline "
            f"{baseline_version} (got {actual_sha}, expected {expected_dtb_sha256.lower()})"
        )
    return selected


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


def compute_profile_extract_digest(cfg: dict) -> str:
    payload = {
        "device": cfg["device"],
        "firmware_extract": cfg.get("firmware_extract") or {},
        "dxe_binary_patches": (cfg.get("verify") or {}).get("dxe_binary_patches") or {},
        "omitted_dxe_guids": (cfg.get("verify") or {}).get("omitted_dxe_guids") or [],
        "required_raw_files": (cfg.get("verify") or {}).get("required_raw_files") or [],
    }
    return sha256_bytes(json.dumps(payload, sort_keys=True).encode("utf-8"))


def is_cache_valid(out_dir: Path, cfg: dict) -> bool:
    stamp_path = out_dir / STAMP_FILENAME
    if not stamp_path.is_file():
        return False
    try:
        stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if stamp.get("profile_extract_digest") != compute_profile_extract_digest(cfg):
        return False
    for rel_str, exp_sha in (stamp.get("files") or {}).items():
        fpath = out_dir / Path(rel_str)
        if not fpath.is_file() or sha256_bytes(fpath.read_bytes()) != exp_sha:
            return False
    return True


def extract_mayfly_bundle(
    firmware_source: Path | None,
    out_dir: Path,
    device_spec: str = "sm8475/xiaomi-mayfly",
    skip_if_cached: bool = False,
    emit_inc: bool = False,
) -> dict:
    cfg = device_config.load_device_spec(device_spec)
    vcfg = cfg["verify"]
    ext_cfg = cfg.get("firmware_extract") or {}
    baseline_version = str(ext_cfg.get("baseline_version") or "LOCKED_BASELINE")
    expected_uefi_sha256 = ext_cfg.get("uefi_elf_sha256")
    expected_vb_sha256 = ext_cfg.get("vendor_boot_sha256")
    target_dtb_model = ext_cfg.get("android_dtb_model")
    expected_dtb_sha256 = ext_cfg.get("android_dtb_sha256")
    expected_raw_count = ext_cfg.get("expected_raw_files_count")
    patched_sha_map: dict[str, str] = dict(ext_cfg.get("patched_dxe_sha256") or {})
    patch_table: dict[str, list[list[str]]] = dict(vcfg.get("dxe_binary_patches") or {})
    omitted_guids = {g.lower() for g in (vcfg.get("omitted_dxe_guids") or [])}
    required_raw_files = list(vcfg.get("required_raw_files") or [])

    if skip_if_cached and is_cache_valid(out_dir, cfg):
        return {
            "status": "cached",
            "device_spec": device_spec,
            "baseline_version": baseline_version,
            "out_dir": str(out_dir),
        }

    if firmware_source is None:
        raise FileNotFoundError(
            f"No valid cached middleware in {out_dir}; pass --firmware (or --firmware-dir) "
            f"pointing to stock firmware {baseline_version} (.tgz/.tar.gz/.zip or directory)."
        )

    blobs = firmware_archive.load_firmware_blobs(
        firmware_source,
        required_files=("uefi.elf", "vendor_boot.img"),
    )
    uefi_raw = blobs["uefi.elf"]
    vb_raw = blobs["vendor_boot.img"]
    uefi_sha = sha256_bytes(uefi_raw)
    vb_sha = sha256_bytes(vb_raw)

    if expected_uefi_sha256 and uefi_sha != expected_uefi_sha256.lower():
        raise BaselineMismatchError(
            f"uefi.elf SHA-256 mismatch against locked baseline {baseline_version} "
            f"(got {uefi_sha}, expected {expected_uefi_sha256.lower()}). "
            f"Cross-version heuristic patching is intentionally disabled; "
            f"please supply unmodified stock firmware {baseline_version}."
        )
    if expected_vb_sha256 and vb_sha != expected_vb_sha256.lower():
        raise BaselineMismatchError(
            f"vendor_boot.img SHA-256 mismatch against locked baseline {baseline_version} "
            f"(got {vb_sha}, expected {expected_vb_sha256.lower()}). "
            f"Please supply unmodified stock firmware {baseline_version}."
        )

    entries = parse_fvs(uefi_raw, "outer")
    by_guid: dict[str, dict] = {}
    for ent in entries:
        by_guid.setdefault(ent["guid"], ent)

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
    applied_patches: dict[str, list[dict]] = {}
    written_files: dict[str, str] = {}

    def _record_write(path: Path, content: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        written_files[path.relative_to(out_dir).as_posix()] = sha256_bytes(content)

    for drv_name, guid, rel_inf in MAYFLY_STOCK_QCOM_DXE_SPECS:
        guid_l = guid.lower()
        if guid_l in omitted_guids:
            continue
        ent = by_guid.get(guid_l)
        if ent is None:
            raise BaselineMismatchError(
                f"Missing stock DXE {drv_name} ({guid_l}) in {firmware_source}; requires {baseline_version}"
            )
        pe = next((b for st, b in ent["sections"] if st == 0x10), None)
        depex = next((b for st, b in ent["sections"] if st == 0x13), None)
        if pe is None:
            raise RuntimeError(f"Stock DXE {drv_name} ({guid_l}) has no PE32 section")

        patched_pe, recs = apply_strict_configured_patches(
            drv_name=drv_name,
            pe_bytes=pe,
            patch_specs=patch_table.get(drv_name, []),
            expected_patched_sha256=patched_sha_map.get(drv_name),
            baseline_version=baseline_version,
        )
        if recs:
            applied_patches[drv_name] = recs

        inf_abs = bin_dir / Path(rel_inf)
        base_name = inf_abs.stem
        _record_write(inf_abs.parent / f"{base_name}.efi", patched_pe)
        if depex is not None:
            _record_write(inf_abs.parent / f"{base_name}.depex", depex)
        _record_write(
            inf_abs,
            generate_inf_text(base_name, guid_l, depex is not None).encode("utf-8"),
        )

        pkg_rel = f"$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/{rel_inf}"
        dxe_dsc_lines.append(f"  {pkg_rel}")
        dxe_inc_lines.append(f"  INF {pkg_rel}")
        guid_to_pkg_inf[guid_l] = pkg_rel

        if drv_name == "EmbeddedMonotonicCounter":
            dxe_dsc_lines.append(f"  {OPEN_SOURCE_FONTDXE_INF}")
            dxe_inc_lines.append(f"  INF {OPEN_SOURCE_FONTDXE_INF}")

    dxe_inc_lines.append("  # GlinkDxe, DisplayDxe, and FeatureEnablerDxe omitted post-ABL ExitBootServices")

    # Extract FREEFORM RawFiles and enforce exact baseline count if configured
    raw_fdf_entries: list[tuple[str, str]] = []
    extracted_raw_names: set[str] = set()
    for ent in entries:
        if ent["type"] == 0x02 and ent["ui"]:
            ui = ent["ui"]
            if ui in extracted_raw_names:
                continue
            raw_b = next((b for st, b in ent["sections"] if st == 0x19), None)
            if raw_b is None:
                continue
            if ui == "uefiplat.cfg":
                _record_write(raw_dir / ui, raw_b)
                extracted_raw_names.add(ui)
            elif ent["where"] == "inner" and (
                ui.startswith("Panel_")
                or ui.startswith("sprconfig_")
                or ui in (
                    "BDS_Menu.cfg",
                    "SecParti.cfg",
                    "logo1.bmp",
                    "PanelSimConfig.csv",
                    "uefipil.cfg",
                    "QcomChargerCfg.cfg",
                )
            ):
                _record_write(raw_dir / ui, raw_b)
                extracted_raw_names.add(ui)
                raw_fdf_entries.append((ent["guid"].upper(), ui))

    missing_req_raw = [r for r in required_raw_files if r not in extracted_raw_names]
    if "uefiplat.cfg" not in extracted_raw_names or missing_req_raw:
        raise BaselineMismatchError(
            f"Missing required RawFiles in {firmware_source}: {missing_req_raw} (requires {baseline_version})"
        )
    if isinstance(expected_raw_count, int) and len(extracted_raw_names) != expected_raw_count:
        raise BaselineMismatchError(
            f"RawFiles count mismatch ({len(extracted_raw_names)} != expected {expected_raw_count}) "
            f"against locked baseline {baseline_version}"
        )

    for fg, ui in raw_fdf_entries:
        dxe_inc_lines.append(
            f"  FILE FREEFORM = {fg} {{\n"
            f"    SECTION UI = \"{ui}\"\n"
            f"    SECTION RAW = $(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/RawFiles/{ui}\n"
            f"  }}"
        )

    apr_ent = by_guid.get(APRIORI_DXE_GUID)
    if apr_ent is None:
        raise RuntimeError("uefi.elf: missing DXE APRIORI FFS")
    apr_raw = next(b for st, b in apr_ent["sections"] if st == 0x19)
    apr_lines = ["APRIORI DXE {"]
    seen_apr_infs: set[str] = set()

    def _append_apr(inf_path: str) -> None:
        if inf_path not in seen_apr_infs:
            apr_lines.append(f"  INF {inf_path}")
            seen_apr_infs.add(inf_path)

    wdog_inf = "$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/QcomPkg/Drivers/QcomWDogDxe/QcomWDogDxe.inf"
    tsens_inf = "$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/QcomPkg/Drivers/TsensDxe/TsensDxe.inf"
    spi_inf = "$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/QcomPkg/Drivers/SPIDxe/SPI.inf"
    buttons_inf = "$(PACKAGE_NAME)/Device/$(TARGET_DEVICE)/Binaries/QcomPkg/Drivers/ButtonsDxe/ButtonsDxe.inf"

    for i in range(0, len(apr_raw), 16):
        ag = str(uuid.UUID(bytes_le=apr_raw[i : i + 16])).lower()
        if ag == GLINKDXE_GUID:
            apr_lines.append("  # GlinkDxe omitted post-ABL ExitBootServices")
            continue
        if ag == FEATUREENABLERDXE_GUID:
            apr_lines.append("  # FeatureEnablerDxe omitted post-ABL (DisplayDxe Demura TA cannot load after TZ milestone)")
            _append_apr(tsens_inf)
            continue
        if ag == DISPLAYDXE_GUID or ag in omitted_guids:
            continue
        if ag == FONTDXE_STOCK_GUID:
            mapped_inf: str | None = OPEN_SOURCE_FONTDXE_INF
        else:
            stock_ent = by_guid.get(ag)
            stock_ui = stock_ent["ui"] if stock_ent else ""
            mapped_inf = guid_to_pkg_inf.get(ag) or OPEN_SOURCE_APRIORI_BY_UI.get(stock_ui)
        if mapped_inf and mapped_inf not in seen_apr_infs:
            _append_apr(mapped_inf)
            if mapped_inf == "MdeModulePkg/Core/Dxe/DxeMain.inf":
                _append_apr("MdeModulePkg/Universal/PCD/Dxe/Pcd.inf")
            elif mapped_inf == "MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf":
                _append_apr(wdog_inf)
            elif mapped_inf == "ArmPkg/Drivers/TimerDxe/TimerDxe.inf":
                _append_apr("AndromedaPkg/Driver/RamPartitionDxe/RamPartitionDxe.inf")
            elif mapped_inf == "MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf":
                _append_apr(OPEN_SOURCE_FONTDXE_INF)
            elif mapped_inf == "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf":
                _append_apr(spi_inf)
            elif mapped_inf == buttons_inf:
                _append_apr(OPEN_SOURCE_SIMPLEFBDXE_INF)
    apr_lines.append("}")

    if emit_inc:
        _record_write(out_dir / "DXE.dsc.inc", ("\n".join(dxe_dsc_lines) + "\n").encode("utf-8"))
        _record_write(out_dir / "DXE.inc", ("\n".join(dxe_inc_lines) + "\n").encode("utf-8"))
        _record_write(out_dir / "APRIORI.inc", ("\n".join(apr_lines) + "\n").encode("utf-8"))
    _record_write(acpi_dir / "DSDT.aml", synthesize_minimal_acpi_dsdt())
    _record_write(
        dtb_android_dir / "android-mayfly.dtb",
        extract_vendor_boot_target_dtb(
            vb_raw,
            target_model=target_dtb_model,
            expected_dtb_sha256=expected_dtb_sha256,
            baseline_version=baseline_version,
            source_label=f"{firmware_source}:vendor_boot.img",
        ),
    )
    _record_write(dtb_linux_dir / "linux-mayfly.dtb", synthesize_minimal_fdt())

    stamp = {
        "device_spec": device_spec,
        "baseline_version": baseline_version,
        "profile_extract_digest": compute_profile_extract_digest(cfg),
        "uefi_elf_sha256": uefi_sha,
        "vendor_boot_sha256": vb_sha,
        "stock_dxe_count": len(guid_to_pkg_inf),
        "patched_dxe_count": len(applied_patches),
        "raw_files_count": len(extracted_raw_names),
        "files": written_files,
    }
    (out_dir / STAMP_FILENAME).write_text(
        json.dumps(stamp, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {
        "status": "extracted",
        "device_spec": device_spec,
        "baseline_version": baseline_version,
        "out_dir": str(out_dir),
        "stock_dxe_count": len(guid_to_pkg_inf),
        "patched_dxe_count": len(applied_patches),
        "raw_files_count": len(extracted_raw_names),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--firmware",
        "--firmware-dir",
        dest="firmware_source",
        default="",
        help=(
            "Path to local stock Fastboot/Factory ROM archive (.tgz / .tar.gz / .tar.zst / .tar.xz / .tar / .zip) "
            "or unpacked ROM / images directory (must match locked baseline)"
        ),
    )
    parser.add_argument(
        "--device-spec",
        default="sm8475/xiaomi-mayfly",
        help="Target device profile spec (default: sm8475/xiaomi-mayfly)",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Untracked local middleware output directory (default: extracted/<soc>/<device>)",
    )
    parser.add_argument(
        "--skip-if-cached",
        action="store_true",
        help="Skip extraction if local cached middleware matches the current device profile stamp",
    )
    parser.add_argument(
        "--emit-inc",
        action="store_true",
        help="Also emit reference DXE.dsc.inc / DXE.inc / APRIORI.inc into --out-dir (tracked in src_overlay by default)",
    )
    args = parser.parse_args(argv)

    cfg = device_config.load_device_spec(args.device_spec)
    out_dir = (
        Path(args.out_dir)
        if args.out_dir.strip()
        else (ROOT / "extracted" / cfg["soc"] / cfg["device"])
    )
    fw_src = Path(args.firmware_source) if args.firmware_source.strip() else None

    try:
        res = extract_mayfly_bundle(
            firmware_source=fw_src,
            out_dir=out_dir,
            device_spec=args.device_spec,
            skip_if_cached=args.skip_if_cached,
            emit_inc=args.emit_inc,
        )
    except BaselineMismatchError as exc:
        print(f"[extract_mayfly_dxe] ERROR (Baseline Mismatch): {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as exc:
        print(f"[extract_mayfly_dxe] ERROR: {exc}", file=sys.stderr)
        return 1

    if res["status"] == "cached":
        print(
            f"[extract_mayfly_dxe] Cached middleware up-to-date for {res['device_spec']} "
            f"({res['baseline_version']}): {res['out_dir']} (skipping extraction)"
        )
    else:
        print(
            f"[extract_mayfly_dxe] Extracted {res['stock_dxe_count']} stock DXEs "
            f"({res['patched_dxe_count']} patched strictly by config) + {res['raw_files_count']} RawFiles "
            f"+ open-source FontDxe/ACPI stub for {res['baseline_version']} -> {res['out_dir']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
