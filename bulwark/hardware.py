"""Hardware inventory: CPU/arch, RAM, board vendor, NICs, GPUs.

Works on x86 (DMI/SMBIOS) and ARM/RISC-V boards (device tree). Everything is
read from /sys and /proc, so it needs no extra tools and no root.
"""
from __future__ import annotations

import os
import platform
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path

SYS = Path(os.environ.get("BULWARK_SYSFS", "/sys"))
PROC = Path(os.environ.get("BULWARK_PROCFS", "/proc"))

# Driver -> (vendor family, notes). Used for display and for tuning quirks.
NIC_DRIVERS: dict[str, tuple[str, str]] = {
    # Intel
    "e1000": ("Intel", "legacy PRO/1000"), "e1000e": ("Intel", "desktop/laptop GbE"),
    "igb": ("Intel", "server GbE (i210/i350)"), "igc": ("Intel", "2.5GbE (i225/i226)"),
    "ixgbe": ("Intel", "10GbE (82599/X540/X550)"), "ixgbevf": ("Intel", "10GbE VF"),
    "i40e": ("Intel", "10/40GbE (X710/XL710)"), "iavf": ("Intel", "adaptive VF"),
    "ice": ("Intel", "25/100GbE (E810)"), "igbvf": ("Intel", "GbE VF"),
    # Realtek
    "r8169": ("Realtek", "GbE/2.5GbE (RTL8111/8125)"), "r8125": ("Realtek", "2.5GbE vendor driver"),
    "r8152": ("Realtek", "USB GbE/2.5GbE"), "8139too": ("Realtek", "legacy 100M"),
    # Broadcom
    "tg3": ("Broadcom", "Tigon3 GbE"), "bnx2": ("Broadcom", "NetXtreme II"),
    "bnx2x": ("Broadcom", "NetXtreme II 10GbE"), "bnxt_en": ("Broadcom", "NetXtreme-C/E"),
    "bcmgenet": ("Broadcom", "Raspberry Pi 4 GbE"), "b44": ("Broadcom", "legacy 100M"),
    # NVIDIA / Mellanox
    "mlx4_en": ("Mellanox", "ConnectX-3"), "mlx5_core": ("Mellanox/NVIDIA", "ConnectX-4+"),
    "forcedeth": ("NVIDIA", "nForce legacy"),
    # Marvell / Aquantia / QLogic / Cavium
    "atlantic": ("Aquantia/Marvell", "AQtion 2.5/5/10GbE"), "mvneta": ("Marvell", "Armada SoC"),
    "mvpp2": ("Marvell", "Armada 7k/8k SoC"), "sky2": ("Marvell", "Yukon-2"),
    "skge": ("Marvell", "Yukon"), "qede": ("QLogic/Marvell", "FastLinQ"),
    "octeon_ep": ("Marvell", "Octeon"), "thunder_bgx": ("Cavium", "ThunderX"),
    # Others: servers and NIC vendors
    "sfc": ("AMD/Solarflare", "XtremeScale"), "cxgb4": ("Chelsio", "T4/T5/T6"),
    "nfp": ("Netronome", "Agilio"), "ionic": ("AMD/Pensando", "DSC"),
    "enic": ("Cisco", "VIC"), "be2net": ("Emulex", "OneConnect"),
    "alx": ("Qualcomm Atheros", "Killer/AR816x"), "atl1c": ("Qualcomm Atheros", "AR813x"),
    "atl1e": ("Qualcomm Atheros", "L1e"), "jme": ("JMicron", "JMC250"),
    "via-rhine": ("VIA", "Rhine"), "via-velocity": ("VIA", "Velocity"),
    "amd-xgbe": ("AMD", "Ryzen Embedded/EPYC 10GbE"), "tn40xx": ("Tehuti", "TN40xx 10GbE"),
    # ARM / RISC-V SoCs (mobile and embedded chips)
    "stmmac": ("Synopsys DWMAC", "many ARM/RISC-V SoCs"), "dwmac-rk": ("Rockchip", "RK3399/RK3568/RK3588"),
    "dwmac-meson8b": ("Amlogic", "Meson SoCs"), "dwmac-sun8i": ("Allwinner", "H3/H5/H6"),
    "dwmac-starfive": ("StarFive", "JH7110 RISC-V"), "dwmac-imx": ("NXP", "i.MX8"),
    "dwmac-qcom-ethqos": ("Qualcomm", "Snapdragon"), "fec": ("NXP", "i.MX FEC"),
    "macb": ("Cadence", "Microchip/SiFive/Zynq"), "mtk_soc_eth": ("MediaTek", "Filogic routers"),
    "ravb": ("Renesas", "R-Car"), "qcom-emac": ("Qualcomm", "EMAC"),
    "cpsw": ("TI", "Sitara/BeagleBone"), "am65-cpsw-nuss": ("TI", "K3 SoCs"),
    "fsl_dpaa2_eth": ("NXP", "Layerscape DPAA2"), "fman": ("NXP", "DPAA1"),
    "lan743x": ("Microchip", "LAN743x"), "smsc95xx": ("Microchip", "USB (older Pi)"),
    "lan78xx": ("Microchip", "USB (Pi 3B+)"),
    # USB adapters
    "ax88179_178a": ("ASIX", "USB 3 GbE"), "asix": ("ASIX", "USB 2"),
    "cdc_ether": ("USB CDC", "generic USB Ethernet"), "cdc_ncm": ("USB CDC", "NCM"),
    "aqc111": ("Aquantia", "USB 5GbE"),
    # Virtual (VMs and clouds)
    "virtio_net": ("VirtIO", "KVM/QEMU/Proxmox"), "vmxnet3": ("VMware", "vmxnet3"),
    "hv_netvsc": ("Microsoft", "Hyper-V/Azure"), "ena": ("Amazon", "AWS ENA"),
    "gve": ("Google", "gVNIC"), "xen-netfront": ("Xen", "PV"),
}

GPU_VENDORS = {"0x10de": "NVIDIA", "0x1002": "AMD", "0x8086": "Intel", "0x1ed5": "Moore Threads"}


def _read(p: Path, default: str = "") -> str:
    try:
        return p.read_text(errors="replace").strip().strip("\x00")
    except OSError:
        return default


@dataclass
class Nic:
    name: str
    driver: str = ""
    bus: str = ""
    pci_id: str = ""
    mac: str = ""
    speed_mbps: int | None = None
    link: bool = False
    vendor: str = "unknown"
    notes: str = ""
    rx_queues: int = 1
    wireless: bool = False


@dataclass
class Gpu:
    vendor: str
    pci_id: str
    driver: str = ""
    compute: str = "none"   # cuda | rocm | openvino | vulkan | none
    ready: bool = False     # driver loaded and runtime usable


@dataclass
class Inventory:
    arch: str
    cpu_model: str
    cpu_count: int
    ram_mb: int
    board_vendor: str
    board_name: str
    nics: list[Nic] = field(default_factory=list)
    unsupported_nics: list[str] = field(default_factory=list)  # PCI IDs with no driver
    gpus: list[Gpu] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _cpu_model() -> str:
    for line in _read(PROC / "cpuinfo").splitlines():
        k, _, v = line.partition(":")
        if k.strip() in ("model name", "Hardware", "cpu model", "uarch", "Model"):
            return v.strip()
    return platform.processor() or platform.machine()


def _ram_mb() -> int:
    for line in _read(PROC / "meminfo").splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) // 1024
    return 0


def _board() -> tuple[str, str]:
    dmi = SYS / "class/dmi/id"
    vendor = _read(dmi / "board_vendor") or _read(dmi / "sys_vendor")
    name = _read(dmi / "board_name") or _read(dmi / "product_name")
    if not vendor:  # ARM / RISC-V: device tree
        model = _read(PROC / "device-tree/model") or _read(SYS / "firmware/devicetree/base/model")
        compat = _read(PROC / "device-tree/compatible").split("\x00")
        vendor = compat[0].split(",")[0] if compat and compat[0] else "unknown"
        name = model or "unknown"
    return vendor or "unknown", name or "unknown"


def _nics() -> list[Nic]:
    out = []
    base = SYS / "class/net"
    if not base.is_dir():
        return out
    for d in sorted(base.iterdir()):
        dev = d / "device"
        if not dev.exists():          # lo, bridges, tunnels: not physical
            continue
        nic = Nic(name=d.name, mac=_read(d / "address"))
        drv = dev / "driver"
        if drv.exists():
            nic.driver = os.path.basename(os.path.realpath(drv))
        sub = dev / "subsystem"
        nic.bus = os.path.basename(os.path.realpath(sub)) if sub.exists() else ""
        if nic.bus == "pci":
            nic.pci_id = f"{_read(dev / 'vendor')[2:]}:{_read(dev / 'device')[2:]}"
        try:
            nic.speed_mbps = int(_read(d / "speed", "-1"))
            if nic.speed_mbps < 0:
                nic.speed_mbps = None
        except ValueError:
            pass
        nic.link = _read(d / "carrier") == "1"
        nic.wireless = (d / "phy80211").exists() or (d / "wireless").exists()
        qdir = d / "queues"
        if qdir.is_dir():
            nic.rx_queues = max(1, len([q for q in qdir.iterdir() if q.name.startswith("rx-")]))
        nic.vendor, nic.notes = NIC_DRIVERS.get(nic.driver, ("unknown", ""))
        out.append(nic)
    return out


def _pci_devices():
    base = SYS / "bus/pci/devices"
    if not base.is_dir():
        return
    for d in sorted(base.iterdir()):
        cls = _read(d / "class")
        drv = d / "driver"
        driver = os.path.basename(os.path.realpath(drv)) if drv.exists() else ""
        yield d, cls, _read(d / "vendor"), _read(d / "device"), driver


def _unsupported_nics() -> list[str]:
    """Network-class PCI devices (0x02xxxx) that no driver claimed."""
    return [f"{v[2:]}:{dv[2:]}" for _, cls, v, dv, drv in _pci_devices()
            if cls.startswith("0x02") and not drv]


def _gpus() -> list[Gpu]:
    gpus = []
    for _, cls, vendor, dev, driver in _pci_devices():
        if not (cls.startswith("0x0300") or cls.startswith("0x0302") or cls.startswith("0x0380")):
            continue
        g = Gpu(vendor=GPU_VENDORS.get(vendor, vendor), pci_id=f"{vendor[2:]}:{dev[2:]}", driver=driver)
        if driver == "nvidia":
            g.compute = "cuda"
            g.ready = shutil.which("nvidia-smi") is not None
        elif driver == "amdgpu":
            g.compute = "rocm"
            g.ready = Path("/dev/kfd").exists()
        elif driver in ("i915", "xe"):
            g.compute = "openvino"
            g.ready = Path("/dev/dri").is_dir()
        elif driver:
            g.compute = "vulkan"
            g.ready = Path("/dev/dri").is_dir()
        gpus.append(g)
    # ARM SoC GPUs / NPUs exposed without PCI (Mali, Adreno, Rockchip NPU)
    if Path("/dev/rknpu").exists() or (SYS / "class/misc/rknpu").exists():
        gpus.append(Gpu(vendor="Rockchip NPU", pci_id="soc", driver="rknpu", compute="rknn", ready=True))
    return gpus


def inventory() -> Inventory:
    vendor, name = _board()
    return Inventory(
        arch=platform.machine(), cpu_model=_cpu_model(), cpu_count=os.cpu_count() or 1,
        ram_mb=_ram_mb(), board_vendor=vendor, board_name=name,
        nics=_nics(), unsupported_nics=_unsupported_nics(), gpus=_gpus(),
    )


def guess_roles(nics: list[Nic]) -> tuple[list[str], list[str]]:
    """Pick WAN/LAN for zero-touch first boot.

    WAN: first NIC with a link that isn't USB (if possible). Everything else is LAN.
    The user confirms or changes this in the setup wizard.
    """
    if not nics:
        return [], []
    wired = [n for n in nics if not n.wireless]
    if not wired:
        return [], []
    linked = [n for n in wired if n.link]
    pool = linked or wired
    wan = next((n for n in pool if n.bus != "usb"), pool[0])
    return [wan.name], [n.name for n in wired if n.name != wan.name]
