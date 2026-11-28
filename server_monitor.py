import asyncio
import glob
import html
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import datetime
from zoneinfo import ZoneInfo
import config

logger = logging.getLogger(__name__)

# Statik apparat ma'lumotlari va SMART disk harorati uchun kesh
_STATIC_HW_CACHE: dict = {}
_DISK_TEMP_CACHE: dict = {"ts": 0.0, "data": []}
_DISK_TEMP_CACHE_TTL = 60.0  # soniya


def format_bytes(num_bytes: float) -> str:
    """Baytlarni tushunarli B / KB / MB / GB / TB formatiga o'tkazish."""
    try:
        val = float(num_bytes)
    except (TypeError, ValueError):
        return "0 B"
    if val < 0:
        val = 0.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit in ("B", "KB"):
                return f"{val:.0f} {unit}"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def get_load_status(load1: float, cores: int) -> str:
    """Load Average ko'rsatkichini CPU yadrolar soniga nisbatan tushunarli holatga aylantirish."""
    safe_cores = max(1, cores or 1)
    ratio = load1 / safe_cores
    if ratio < 0.5:
        return "🟢 Yengil"
    if ratio < 0.85:
        return "🟡 O'rtacha"
    if ratio < 1.2:
        return "🟠 Yuqori"
    return "🔴 Haddan tashqari"


def get_cpu_percent(sample_duration: float = 0.2) -> float:
    """
    /proc/stat orqali protsessor (CPU) dan foydalanish foizini hisoblash.
    """
    try:
        with open("/proc/stat", "r") as f:
            fields1 = [float(col) for col in f.readline().strip().split()[1:5]]
        time.sleep(sample_duration)
        with open("/proc/stat", "r") as f:
            fields2 = [float(col) for col in f.readline().strip().split()[1:5]]

        idle_delta = fields2[3] - fields1[3]
        total_delta = sum(fields2) - sum(fields1)
        if total_delta <= 0:
            return 0.0
        usage = 100.0 * (1.0 - idle_delta / total_delta)
        return max(0.0, min(100.0, round(usage, 1)))
    except Exception as e:
        logger.warning(f"CPU foizini hisoblashda xatolik: {e}")
        return 0.0


def get_load_average() -> tuple[float, float, float]:
    """
    Tizim yuklamasi (Load Average: 1, 5, 15 daqiqa).
    """
    try:
        load1, load5, load15 = os.getloadavg()
        return round(load1, 2), round(load5, 2), round(load15, 2)
    except Exception:
        try:
            with open("/proc/loadavg", "r") as f:
                parts = f.readline().split()
                return float(parts[0]), float(parts[1]), float(parts[2])
        except Exception:
            return 0.0, 0.0, 0.0


def get_memory_usage() -> dict:
    """
    Operativ xotira (RAM) va Swap dan foydalanish statistikasi.
    """
    mem = {}
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = parts[1].strip().split()[0]
                    mem[key] = int(val)

        total_kb = mem.get("MemTotal", 0)
        free_kb = mem.get("MemFree", 0)
        avail_kb = mem.get("MemAvailable", free_kb)
        used_kb = max(0, total_kb - avail_kb)

        swap_total_kb = mem.get("SwapTotal", 0)
        swap_free_kb = mem.get("SwapFree", 0)
        swap_used_kb = max(0, swap_total_kb - swap_free_kb)

        total_mb = total_kb / 1024
        used_mb = used_kb / 1024
        free_mb = free_kb / 1024
        avail_mb = avail_kb / 1024
        percent = (used_kb / total_kb * 100) if total_kb > 0 else 0.0
        swap_percent = (swap_used_kb / swap_total_kb * 100) if swap_total_kb > 0 else 0.0

        return {
            "total_mb": round(total_mb, 1),
            "used_mb": round(used_mb, 1),
            "free_mb": round(free_mb, 1),
            "avail_mb": round(avail_mb, 1),
            "total_gb": round(total_kb / (1024**2), 2),
            "used_gb": round(used_kb / (1024**2), 2),
            "avail_gb": round(avail_kb / (1024**2), 2),
            "percent": round(percent, 1),
            "swap_total_gb": round(swap_total_kb / (1024**2), 2),
            "swap_used_gb": round(swap_used_kb / (1024**2), 2),
            "swap_percent": round(swap_percent, 1),
        }
    except Exception as e:
        logger.warning(f"Xotira statistikasini olishda xato: {e}")
        return {
            "total_mb": 0.0,
            "used_mb": 0.0,
            "free_mb": 0.0,
            "avail_mb": 0.0,
            "total_gb": 0.0,
            "used_gb": 0.0,
            "avail_gb": 0.0,
            "percent": 0.0,
            "swap_total_gb": 0.0,
            "swap_used_gb": 0.0,
            "swap_percent": 0.0,
        }


def get_disk_usage(path: str = "/") -> dict:
    """
    Disk xotirasidan foydalanish ko'rsatkichlari.
    """
    try:
        usage = shutil.disk_usage(path)
        total_gb = usage.total / (1024**3)
        used_gb = usage.used / (1024**3)
        free_gb = usage.free / (1024**3)
        percent = (usage.used / usage.total * 100) if usage.total > 0 else 0.0
        return {
            "total_gb": round(total_gb, 2),
            "used_gb": round(used_gb, 2),
            "free_gb": round(free_gb, 2),
            "percent": round(percent, 1),
        }
    except Exception as e:
        logger.warning(f"Disk statistikasini olishda xato: {e}")
        return {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}


def get_all_disks_usage() -> list[dict]:
    """
    Barcha haqiqiy ulangan disk bo'limlari (/, /home, /mnt/... va h.k.) statistikasi.
    """
    disks = []
    seen_devs = set()
    skip_fs = {
        "tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs",
        "cgroup", "cgroup2", "devpts", "securityfs", "pstore", "efivarfs",
        "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "fusectl",
        "configfs", "ramfs", "binfmt_misc", "rpc_pipefs", "nsfs",
    }
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mount, fstype = parts[0], parts[1], parts[2]
                if fstype in skip_fs or not dev.startswith("/dev/"):
                    continue
                if "/snap/" in mount or "/docker/" in mount or "/boot/efi" == mount:
                    continue
                if dev in seen_devs:
                    continue
                try:
                    usage = shutil.disk_usage(mount)
                except Exception:
                    continue
                if usage.total < 100 * 1024 * 1024:  # < 100 MB bo'lgan kichik boot bo'limlarni o'tkazamiz
                    continue
                seen_devs.add(dev)
                disks.append({
                    "device": dev,
                    "mount": mount,
                    "fstype": fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_gb": round(usage.used / (1024**3), 2),
                    "free_gb": round(usage.free / (1024**3), 2),
                    "percent": round((usage.used / usage.total * 100) if usage.total > 0 else 0.0, 1),
                })
    except Exception as e:
        logger.debug(f"Disk bo'limlarini o'qishda xatolik: {e}")

    if not disks:
        root = get_disk_usage("/")
        root["mount"] = "/"
        root["device"] = "/"
        disks.append(root)
    return disks


def get_physical_disks() -> list[dict]:
    """
    Fizik disklar (HDD/SSD/NVMe) ro'yxati, modeli va hajmi.
    """
    disks = []
    try:
        for name in sorted(os.listdir("/sys/block")):
            if not (name.startswith("sd") or name.startswith("nvme") or name.startswith("vd") or name.startswith("mmcblk")):
                continue
            base = f"/sys/block/{name}"
            size_sectors = 0
            try:
                with open(f"{base}/size", "r") as f:
                    size_sectors = int(f.read().strip())
            except Exception:
                pass
            if size_sectors <= 0:
                continue

            size_gb = round((size_sectors * 512) / (1024**3), 1)
            model = name
            for m_path in (f"{base}/device/model", f"{base}/device/name"):
                if os.path.exists(m_path):
                    try:
                        with open(m_path, "r") as f:
                            m_val = f.read().strip()
                            if m_val:
                                model = " ".join(m_val.split())
                                break
                    except Exception:
                        pass

            disk_type = "Disk"
            if name.startswith("nvme"):
                disk_type = "NVMe"
            else:
                rot_path = f"{base}/queue/rotational"
                if os.path.exists(rot_path):
                    try:
                        with open(rot_path, "r") as f:
                            disk_type = "HDD" if f.read().strip() == "1" else "SSD"
                    except Exception:
                        pass

            disks.append({
                "name": name,
                "path": f"/dev/{name}",
                "model": model,
                "size_gb": size_gb,
                "type": disk_type,
            })
    except Exception as e:
        logger.debug(f"Fizik disklarni o'qishda xatolik: {e}")
    return disks


def get_cpu_specs() -> dict:
    """
    Protsessor (CPU) modeli, yadrolar soni, joriy va maksimal chastotasi.
    """
    model = platform.processor() or "Noma'lum CPU"
    cores = os.cpu_count() or 1
    physical_cores = cores
    mhz_values = []
    cache_size = ""

    try:
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if ":" not in line:
                    continue
                k, v = [p.strip() for p in line.split(":", 1)]
                if k == "model name" and v:
                    model = " ".join(v.split())
                elif k == "cpu cores" and v.isdigit():
                    physical_cores = int(v)
                elif k == "cpu MHz":
                    try:
                        mhz_values.append(float(v))
                    except ValueError:
                        pass
                elif k == "cache size" and v and not cache_size:
                    cache_size = v
    except Exception:
        pass

    # Live chastota (cpufreq mavjud bo'lsa aniqroq)
    cur_mhz = round(sum(mhz_values) / len(mhz_values), 0) if mhz_values else 0.0
    max_mhz = 0.0
    freq_files = sorted(glob.glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq"))
    if freq_files:
        freqs = []
        for fp in freq_files:
            try:
                with open(fp, "r") as f:
                    freqs.append(int(f.read().strip()) / 1000.0)
            except Exception:
                pass
        if freqs:
            cur_mhz = round(sum(freqs) / len(freqs), 0)

    for max_fp in (
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
    ):
        if os.path.exists(max_fp):
            try:
                with open(max_fp, "r") as f:
                    max_mhz = round(int(f.read().strip()) / 1000.0, 0)
                    break
            except Exception:
                pass

    return {
        "model": model,
        "physical_cores": physical_cores,
        "threads": cores,
        "cur_mhz": cur_mhz,
        "max_mhz": max_mhz,
        "cur_ghz": round(cur_mhz / 1000.0, 2) if cur_mhz else 0.0,
        "max_ghz": round(max_mhz / 1000.0, 2) if max_mhz else 0.0,
        "cache": cache_size,
    }


def get_system_hardware_info() -> dict:
    """
    Server/kompyuter modeli, ishlab chiqaruvchi va GPU ma'lumotlari (keshlanadi).
    """
    if _STATIC_HW_CACHE:
        return dict(_STATIC_HW_CACHE)

    vendor = ""
    product = ""
    for path, target in (
        ("/sys/class/dmi/id/sys_vendor", "vendor"),
        ("/sys/class/dmi/id/product_name", "product"),
    ):
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    val = f.read().strip()
                    if val and val.lower() not in ("to be filled by o.e.m.", "default string", "none"):
                        if target == "vendor":
                            vendor = val
                        else:
                            product = val
            except Exception:
                pass

    machine_model = product or vendor or "Linux Server"
    if vendor and product and vendor.lower() not in product.lower():
        machine_model = f"{vendor} {product}"

    gpu = ""
    if shutil.which("lspci"):
        try:
            res = subprocess.run(["lspci"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if "VGA compatible controller:" in line or "3D controller:" in line:
                        gpu = line.split(":", 2)[-1].strip()
                        break
        except Exception:
            pass

    _STATIC_HW_CACHE["machine_model"] = machine_model
    _STATIC_HW_CACHE["gpu"] = gpu
    return dict(_STATIC_HW_CACHE)


def get_uptime() -> str:
    """
    Server qancha vaqtdan beri uzluksiz ishlab turganini (Uptime) aniqlash.
    """
    try:
        with open("/proc/uptime", "r") as f:
            seconds = float(f.readline().split()[0])
        days = int(seconds // (24 * 3600))
        hours = int((seconds % (24 * 3600)) // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = int(seconds % 60)

        parts = []
        if days > 0:
            parts.append(f"{days} kun")
        if hours > 0:
            parts.append(f"{hours} soat")
        if minutes > 0:
            parts.append(f"{minutes} daqiqa")
        parts.append(f"{secs} soniya")
        return " ".join(parts)
    except Exception:
        return "Noma'lum"


def get_system_info() -> dict:
    """
    Operatsion tizim va arxitektura ma'lumotlari.
    """
    distro = "Linux"
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        distro = line.split("=")[1].strip().strip('"')
                        break
        except Exception:
            pass

    return {
        "hostname": platform.node(),
        "os": distro,
        "kernel": platform.release(),
        "arch": platform.machine(),
    }


def get_network_io() -> dict:
    """
    Tarmoq orqali qabul qilingan va uzatilgan trafik hajmi (MB).
    """
    try:
        rx_bytes, tx_bytes = 0, 0
        with open("/proc/net/dev", "r") as f:
            lines = f.readlines()[2:]
            for line in lines:
                parts = line.split(":")
                if len(parts) == 2:
                    iface = parts[0].strip()
                    if iface == "lo":
                        continue
                    data = parts[1].split()
                    rx_bytes += int(data[0])
                    tx_bytes += int(data[8])
        return {
            "rx_mb": round(rx_bytes / (1024**2), 2),
            "tx_mb": round(tx_bytes / (1024**2), 2),
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
        }
    except Exception:
        return {"rx_mb": 0.0, "tx_mb": 0.0, "rx_bytes": 0, "tx_bytes": 0}


def get_network_details() -> dict:
    """
    Tarmoq trafigi (tushunarli formatda), lokal IP va faol TCP ulanishlar soni.
    """
    io = get_network_io()
    rx_bytes = io.get("rx_bytes", 0)
    tx_bytes = io.get("tx_bytes", 0)

    local_ip = "Noma'lum"
    primary_iface = ""
    try:
        res = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0 and res.stdout.strip():
            for line in res.stdout.strip().splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    iface = parts[1]
                    ip_cidr = parts[3].split("/")[0]
                    if not iface.startswith(("docker", "br-", "veth", "tailscale")):
                        primary_iface = iface
                        local_ip = ip_cidr
                        break
                    elif local_ip == "Noma'lum":
                        primary_iface = iface
                        local_ip = ip_cidr
    except Exception:
        try:
            res = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip():
                local_ip = res.stdout.strip().split()[0]
        except Exception:
            pass

    active_tcp = 0
    for tcp_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        if os.path.exists(tcp_file):
            try:
                with open(tcp_file, "r") as f:
                    for line in f.readlines()[1:]:
                        cols = line.split()
                        # 01 = TCP_ESTABLISHED
                        if len(cols) >= 4 and cols[3] == "01":
                            active_tcp += 1
            except Exception:
                pass

    return {
        "rx_mb": io["rx_mb"],
        "tx_mb": io["tx_mb"],
        "rx_human": format_bytes(rx_bytes),
        "tx_human": format_bytes(tx_bytes),
        "local_ip": local_ip,
        "primary_iface": primary_iface,
        "active_tcp": active_tcp,
    }


def _temp_icon(temp_c: float, max_c: float | None = None, is_disk: bool = False) -> str:
    """Harorat qiymatiga ko'ra holat belgisi."""
    warn = 50.0 if is_disk else 68.0
    crit = 60.0 if is_disk else 82.0
    if max_c and not is_disk and max_c > 30:
        crit = min(crit, max_c - 5.0)
        warn = min(warn, crit - 12.0)
    if temp_c >= crit:
        return "🔴"
    if temp_c >= warn:
        return "🟡"
    return "🟢"


def _get_disk_smart_temperatures() -> list[dict]:
    """
    Fizik disklarning SMART haroratini o'qish (60 soniya kesh bilan).
    """
    now = time.time()
    if now - _DISK_TEMP_CACHE["ts"] < _DISK_TEMP_CACHE_TTL and _DISK_TEMP_CACHE["data"]:
        return list(_DISK_TEMP_CACHE["data"])

    smartctl_bin = shutil.which("smartctl") or ("/usr/sbin/smartctl" if os.path.exists("/usr/sbin/smartctl") else None)
    if not smartctl_bin:
        return []

    results = []
    for d in get_physical_disks():
        dev_path = d["path"]
        try:
            res = subprocess.run(
                [smartctl_bin, "-n", "standby", "-A", "-j", dev_path],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if not res.stdout.strip():
                continue
            data = json.loads(res.stdout)
            temp_val = None
            temp_obj = data.get("temperature")
            if isinstance(temp_obj, dict) and temp_obj.get("current") is not None:
                temp_val = float(temp_obj["current"])
            else:
                ata_attrs = data.get("ata_smart_attributes", {}).get("table", [])
                for attr in ata_attrs:
                    if attr.get("id") in (194, 190):  # Temperature_Celsius / Airflow_Temperature_Cel
                        raw_val = attr.get("raw", {}).get("value")
                        if raw_val is not None:
                            # Ba'zi disklar packed raw (masalan 35 | min/max) qaytaradi, quyi 8 bit haqiqiy °C
                            candidate = int(raw_val) & 0xFF
                            if 5 <= candidate <= 100:
                                temp_val = float(candidate)
                                break
            if temp_val is not None and 0 < temp_val < 120:
                results.append({
                    "device": d["name"],
                    "model": d["model"],
                    "size_gb": d["size_gb"],
                    "type": d["type"],
                    "temp_c": round(temp_val, 1),
                    "status_icon": _temp_icon(temp_val, is_disk=True),
                })
        except Exception:
            continue

    _DISK_TEMP_CACHE["ts"] = now
    _DISK_TEMP_CACHE["data"] = list(results)
    return results


def get_temperatures(hwmon_root: str = "/sys/class/hwmon", thermal_root: str = "/sys/class/thermal") -> dict:
    """
    Serverdagi CPU, Disk, GPU, tizim platalari harorati va ventilyator (Fan) tezligini o'qish.
    """
    cpu_temps: list[dict] = []
    gpu_temps: list[dict] = []
    other_temps: list[dict] = []
    fans: list[dict] = []
    valid_physical_temps: list[float] = []

    # 1. /sys/class/hwmon/hwmon*
    if os.path.isdir(hwmon_root):
        for hw_name in sorted(os.listdir(hwmon_root)):
            hw_dir = os.path.join(hwmon_root, hw_name)
            if not os.path.isdir(hw_dir):
                continue
            driver = hw_name
            name_file = os.path.join(hw_dir, "name")
            if os.path.exists(name_file):
                try:
                    with open(name_file, "r") as f:
                        driver = f.read().strip() or hw_name
                except Exception:
                    pass

            # Harorat sensorlari
            for inp_path in sorted(glob.glob(os.path.join(hw_dir, "temp*_input"))):
                prefix = inp_path[:-len("_input")]
                try:
                    with open(inp_path, "r") as f:
                        temp_c = round(int(f.read().strip()) / 1000.0, 1)
                except Exception:
                    continue

                if temp_c < -20 or temp_c > 150:
                    continue

                label = driver
                label_file = f"{prefix}_label"
                if os.path.exists(label_file):
                    try:
                        with open(label_file, "r") as f:
                            lbl = f.read().strip()
                            if lbl:
                                label = f"{driver} ({lbl})"
                    except Exception:
                        pass

                max_c = None
                for limit_suffix in ("_max", "_crit"):
                    limit_file = f"{prefix}{limit_suffix}"
                    if os.path.exists(limit_file):
                        try:
                            with open(limit_file, "r") as f:
                                val = round(int(f.read().strip()) / 1000.0, 1)
                                if 20 < val <= 130:
                                    max_c = val
                                    break
                        except Exception:
                            pass

                d_low = driver.lower()
                # AMD Family 15h/16h k10temp idle vaqtida Tctl 0..15°C ko'rsatishi xususiyati
                is_tctl_idle = d_low == "k10temp" and temp_c < 15.0
                if not is_tctl_idle:
                    valid_physical_temps.append(temp_c)

                entry = {
                    "driver": driver,
                    "label": label,
                    "temp_c": temp_c,
                    "max_c": max_c,
                    "is_tctl_idle": is_tctl_idle,
                    "status_icon": "🟢" if is_tctl_idle else _temp_icon(temp_c, max_c),
                }

                if any(k in d_low for k in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "x86_pkg_temp")):
                    cpu_temps.append(entry)
                elif any(k in d_low for k in ("amdgpu", "radeon", "nouveau", "nvidia")):
                    gpu_temps.append(entry)
                else:
                    other_temps.append(entry)

            # Ventilyator (Fan) RPM sensorlari
            for fan_path in sorted(glob.glob(os.path.join(hw_dir, "fan*_input"))):
                try:
                    with open(fan_path, "r") as f:
                        rpm = int(f.read().strip())
                    if rpm > 0:
                        f_prefix = fan_path[:-len("_input")]
                        f_label = os.path.basename(f_prefix)
                        if os.path.exists(f"{f_prefix}_label"):
                            with open(f"{f_prefix}_label", "r") as lf:
                                f_label = lf.read().strip() or f_label
                        fans.append({"label": f"{driver} {f_label}", "rpm": rpm})
                except Exception:
                    pass

    # 2. /sys/class/thermal/thermal_zone*
    if os.path.isdir(thermal_root):
        for tz_name in sorted(os.listdir(thermal_root)):
            if not tz_name.startswith("thermal_zone"):
                continue
            tz_dir = os.path.join(thermal_root, tz_name)
            temp_file = os.path.join(tz_dir, "temp")
            type_file = os.path.join(tz_dir, "type")
            if not os.path.exists(temp_file):
                continue
            try:
                with open(temp_file, "r") as f:
                    temp_c = round(int(f.read().strip()) / 1000.0, 1)
                if temp_c <= 0 or temp_c > 150:
                    continue
                tz_type = tz_name
                if os.path.exists(type_file):
                    with open(type_file, "r") as f:
                        tz_type = f.read().strip() or tz_name
                valid_physical_temps.append(temp_c)
                entry = {
                    "driver": tz_type,
                    "label": tz_type,
                    "temp_c": temp_c,
                    "max_c": None,
                    "is_tctl_idle": False,
                    "status_icon": _temp_icon(temp_c),
                }
                if any(k in tz_type.lower() for k in ("cpu", "x86_pkg", "soc", "tcpu")):
                    if not cpu_temps:
                        cpu_temps.append(entry)
                else:
                    other_temps.append(entry)
            except Exception:
                pass

    # 3. Disk SMART haroratlari
    disk_temps = _get_disk_smart_temperatures()
    for dt in disk_temps:
        valid_physical_temps.append(dt["temp_c"])

    # 4. NVIDIA GPU (nvidia-smi)
    if shutil.which("nvidia-smi"):
        try:
            res = subprocess.run(
                ["nvidia-smi", "--query-gpu=name,temperature.gpu", "--format=csv,noheader,nounits"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res.returncode == 0 and res.stdout.strip():
                for line in res.stdout.strip().splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 2:
                        t_val = float(parts[1])
                        valid_physical_temps.append(t_val)
                        gpu_temps.append({
                            "driver": "nvidia",
                            "label": parts[0],
                            "temp_c": round(t_val, 1),
                            "max_c": None,
                            "is_tctl_idle": False,
                            "status_icon": _temp_icon(t_val),
                        })
        except Exception:
            pass

    max_temp = round(max(valid_physical_temps), 1) if valid_physical_temps else None
    return {
        "cpu_temps": cpu_temps,
        "disk_temps": disk_temps,
        "gpu_temps": gpu_temps,
        "other_temps": other_temps,
        "fans": fans,
        "max_temp_c": max_temp,
    }


def format_temp_summary(temps: dict) -> list[str]:
    """
    Harorat ma'lumotlarini foydalanuvchi uchun tushunarli satrlarga formatlash.
    """
    lines: list[str] = []
    for c in temps.get("cpu_temps", [])[:3]:
        if c.get("is_tctl_idle"):
            max_info = f" | Chegara: {c['max_c']:.0f}°C" if c.get("max_c") else ""
            lines.append(
                f"   └ CPU: 🟢 <code>Normal / Salqin</code> (Tctl: <code>{c['temp_c']}°C</code>{max_info})"
            )
        else:
            max_info = f" / maks {c['max_c']:.0f}°C" if c.get("max_c") else ""
            lines.append(
                f"   └ {html.escape(c['label'])}: {c['status_icon']} <code>{c['temp_c']}°C</code>{max_info}"
            )

    for g in temps.get("gpu_temps", [])[:2]:
        lines.append(f"   └ GPU ({html.escape(g['label'])}): {g['status_icon']} <code>{g['temp_c']}°C</code>")

    for d in temps.get("disk_temps", [])[:4]:
        lines.append(
            f"   └ Disk {html.escape(d['device'])} ({html.escape(d['type'])}): {d['status_icon']} <code>{d['temp_c']}°C</code>"
        )

    for o in temps.get("other_temps", [])[:2]:
        lines.append(f"   └ {html.escape(o['label'])}: {o['status_icon']} <code>{o['temp_c']}°C</code>")

    for fan in temps.get("fans", [])[:2]:
        lines.append(f"   └ Fan ({html.escape(fan['label'])}): 💨 <code>{fan['rpm']} RPM</code>")

    if not lines:
        lines.append("   └ <i>Harorat datchiklari topilmadi (yoki virtual muhit)</i>")
    return lines


def get_top_processes(n: int = 7) -> list[dict]:
    """
    Eng ko'p CPU va RAM ishlatayotgan jarayonlarni aniqlash.
    """
    processes = []
    try:
        res = subprocess.run(
            ["ps", "-eo", "pid,%cpu,%mem,comm", "--sort=-%cpu"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        lines = res.stdout.strip().split("\n")
        for line in lines[1 : n + 1]:
            parts = line.split(maxsplit=3)
            if len(parts) >= 4:
                processes.append({
                    "pid": parts[0],
                    "cpu": parts[1],
                    "mem": parts[2],
                    "comm": parts[3],
                })
    except Exception as e:
        logger.warning(f"Top jarayonlarni olishda xatolik: {e}")
    return processes


def check_service_status(service_name: str) -> dict:
    """
    Biror servis yoki jarayon holatini tekshirish.
    """
    clean_name = service_name.replace(".service", "").strip()

    # 1. systemctl orqali tekshirish
    try:
        res = subprocess.run(
            ["systemctl", "is-active", service_name],
            capture_output=True,
            text=True,
            timeout=2,
        )
        out = res.stdout.strip()
        err = res.stderr.strip()
        if "not been booted with systemd" not in err and "not been booted with systemd" not in out:
            if out == "active":
                return {"name": clean_name, "status": "active", "type": "systemd", "details": "Faol ishlab turibdi"}
            elif out == "failed":
                err_log = ""
                try:
                    j_res = subprocess.run(
                        ["journalctl", "-u", service_name, "-n", "3", "--no-pager"],
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    err_log = j_res.stdout.strip()
                except Exception:
                    pass
                return {
                    "name": clean_name,
                    "status": "failed",
                    "type": "systemd",
                    "details": err_log or "Servis ishlamay qoldi (failed)",
                }
            elif out in ("inactive", "deactivating"):
                return {"name": clean_name, "status": "inactive", "type": "systemd", "details": "Servis to'xtatilgan"}
    except Exception:
        pass

    # 2. Process (ps) orqali tekshirish
    try:
        res = subprocess.run(["ps", "-eo", "comm,args"], capture_output=True, text=True, timeout=2)
        lines = res.stdout.lower()
        for line in lines.split("\n"):
            if clean_name.lower() in line and "ps -eo" not in line and "check_service" not in line:
                return {"name": clean_name, "status": "active", "type": "process", "details": "Jarayon faol"}
        return {"name": clean_name, "status": "inactive", "type": "process", "details": "Jarayon topilmadi"}
    except Exception as e:
        return {"name": clean_name, "status": "unknown", "type": "unknown", "details": str(e)}


def check_all_services(services: list[str]) -> list[dict]:
    """Barcha monitoring qilinadigan servislarni tekshirish."""
    return [check_service_status(s) for s in services]


# =====================================================================
# KENGAYTIRILGAN LOG VA SERVER HARAKATLARINI TAHLIL QILISH (CLASSIFIER)
# =====================================================================
def is_ignorable_log_line(line_lower: str) -> bool:
    """Ahamiyatsiz, vaqtinchalik yoki shovqinli (spam) loglarni chetlatish."""
    for pattern in getattr(config, "IGNORE_LOG_PATTERNS", []):
        if pattern in line_lower:
            return True
    return False


def _is_system_journal_entry_ignored(obj: dict) -> bool:
    """
    Journalctl JSON yozuvi foydalanuvchi sessiyasi shovqini yoki botning o'z logi ekanligini tekshirish.
    """
    ident = str(obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or "").lower()
    unit = str(obj.get("_SYSTEMD_UNIT") or "").lower()
    user_unit = str(obj.get("_SYSTEMD_USER_UNIT") or "").lower()

    # Botning o'z loglari qayta alert bo'lmasligi uchun
    if "server-master-bot" in ident or "server-master-bot" in unit:
        return True

    # Foydalanuvchi systemd (--user) sessiya loglari (masalan: systemd[3991]: Reached target shutdown.target)
    if user_unit:
        return True

    uid = str(obj.get("_UID", ""))
    pid = str(obj.get("_PID", ""))
    if ident in ("systemd", "(sd-pam)") and pid != "1" and uid not in ("0", ""):
        return True

    # Shovqinli fon servislari
    noisy_idents = {
        "snapd", "packagekitd", "fwupd", "rtkit-daemon", "wpa_supplicant",
        "avahi-daemon", "colord", "udisksd", "accounts-daemon", "bluetoothd",
        "modemmanager", "systemd-tmpfiles",
    }
    if ident in noisy_idents:
        return True

    return False


def _extract_log_summary(category: str, line: str) -> str:
    """Log matnidan foydalanuvchi uchun sodda va tushunarli izoh ajratib olish."""
    if category == "security":
        user_m = re.search(r"(?:for invalid user |for user |for )(\S+)", line)
        ip_m = re.search(r"from (\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)", line)
        cmd_m = re.search(r"COMMAND=([^\n;]+)", line)
        sudo_user_m = re.search(r"sudo:\s*([^:\s]+)", line)
        if cmd_m:
            admin_u = sudo_user_m.group(1) if sudo_user_m else "admin"
            return f"Admin: {admin_u} | Buyruq: {cmd_m.group(1).strip()}"
        parts = []
        if user_m:
            parts.append(f"Foydalanuvchi: {user_m.group(1)}")
        if ip_m:
            parts.append(f"IP: {ip_m.group(1)}")
        if parts:
            return " | ".join(parts)

    elif category == "service":
        unit_m = re.search(r"([A-Za-z0-9_@.-]+\.service)", line)
        if unit_m:
            return f"Servis: {unit_m.group(1)}"

    elif category == "system":
        if "oom" in line.lower() or "out of memory" in line.lower():
            proc_m = re.search(r"Killed process \d+ \(([^)]+)\)", line)
            if proc_m:
                return f"Xotira yetishmagani uchun «{proc_m.group(1)}» jarayoni to'xtatildi"
            return "Xotira yetishmagani uchun jarayon majburiy to'xtatildi"
        if "reboot" in line.lower() or "shutdown" in line.lower() or "power" in line.lower():
            return "Asosiy tizim (PID 1) o'chmoqda yoki qayta yuklanmoqda"

    return ""


def _is_non_root_systemd_prefix(line_lower: str) -> bool:
    """Agar satr systemd[PID] bilan boshlansa va PID != 1 bo'lsa True qaytaradi."""
    m = re.search(r"\bsystemd\[(\d+)\]", line_lower)
    if m and m.group(1) != "1":
        return True
    return False


def classify_log_entry(raw_line: str, source: str = "") -> dict | None:
    """
    Har qanday log satrini tahlil qilib, uning qaysi server harakati yoki
    hodisasi ekanligini (Security, Sudo, Service, Error, Warning, System, Action) aniqlaydi.
    """
    line = raw_line.strip()
    if not line:
        return None

    line_lower = line.lower()

    # Spam va keraksiz shovqin loglarni chetlatish
    if is_ignorable_log_line(line_lower):
        return None

    # Foydalanuvchi systemd (--user, PID != 1) loglarini umuman o'tkazib yuborish
    if _is_non_root_systemd_prefix(line_lower):
        return None

    is_journalctl = source == "journalctl"

    # 1. XAVFSIZLIK VA KIRISH AMALLARI (SECURITY)
    if "security" in config.WATCH_LOG_CATEGORIES:
        # Muvaffaqiyatsiz kirish urinishlari (Brute-force xavfi)
        if any(kw in line_lower for kw in [
            "failed password for",
            "authentication failure",
            "invalid user",
            "pam: authentication failure",
            "failed publickey",
        ]):
            return {
                "category": "security",
                "emoji": "🚨",
                "title": "XAVFSIZLIK: Noto'g'ri Parol / Kirish Urinishi",
                "summary": _extract_log_summary("security", line),
                "severity": "HIGH",
                "source": source,
                "text": line,
            }

        # Muvaffaqiyatli SSH / Tizim kirishlari
        if any(kw in line_lower for kw in [
            "accepted password for",
            "accepted publickey for",
            "accepted keyboard-interactive",
        ]):
            return {
                "category": "security",
                "emoji": "🔐",
                "title": "XAVFSIZLIK: Serverga SSH Orqali Kirildi",
                "summary": _extract_log_summary("security", line),
                "severity": "NOTICE",
                "source": source,
                "text": line,
            }

        # SUDO orqali buyruq bajarilishi
        if "command=" in line_lower and ("sudo" in line_lower or "sudo:" in line_lower):
            return {
                "category": "security",
                "emoji": "👤",
                "title": "SUDO: Administrator Buyrug'i Bajarildi",
                "summary": _extract_log_summary("security", line),
                "severity": "NOTICE",
                "source": source,
                "text": line,
            }

    # 2. TIZIM VA RESURS AVARIYALARI (SYSTEM)
    if "system" in config.WATCH_LOG_CATEGORIES:
        # OOM Killer (xotira yetishmovchiligidan jarayon o'ldirilishi)
        if any(kw in line_lower for kw in ["out of memory: killed process", "oom-killer", "invoked oom-killer"]):
            return {
                "category": "system",
                "emoji": "💀",
                "title": "TIZIM: Xotira To'ldi (OOM Killer)",
                "summary": _extract_log_summary("system", line),
                "severity": "CRITICAL",
                "source": source,
                "text": line,
            }

        # Haqiqiy server o'chishi yoki qayta yuklanishi (faqat PID 1 / tizim darajasi)
        has_system_shutdown_kw = any(kw in line_lower for kw in [
            "system is rebooting",
            "system is powering down",
            "shutting down for system halt",
            "shutting down for reboot",
            "reached target reboot.target",
            "reached target poweroff.target",
            "reached target halt.target",
            "reached target shutdown.target",
        ])
        if has_system_shutdown_kw:
            # journalctl da systemd[1] yoki systemd-logind bo'lmasa, user target chalkashuvini oldini olamiz
            if is_journalctl and "reached target shutdown.target" in line_lower and "systemd[1]" not in line_lower:
                has_system_shutdown_kw = False
            if has_system_shutdown_kw:
                return {
                    "category": "system",
                    "emoji": "⚠️",
                    "title": "TIZIM: Server O'chirilmoqda yoki Qayta Yuklanmoqda",
                    "summary": _extract_log_summary("system", line),
                    "severity": "CRITICAL",
                    "source": source,
                    "text": line,
                }

        # Kernel Panic
        if "kernel panic" in line_lower or "bug: unable to handle page fault" in line_lower:
            return {
                "category": "system",
                "emoji": "🔥",
                "title": "TIZIM: Yadro Xatoligi (Kernel Panic)",
                "summary": "Linux yadrosida jiddiy xatolik yuz berdi",
                "severity": "CRITICAL",
                "source": source,
                "text": line,
            }

    # 3. SERVISLAR AMALLARI VA O'ZGARISHLARI (SERVICE)
    # Journalctl dan keladigan muhim servis yiqilishlari ham doim ushlansin
    if any(kw in line_lower for kw in ["failed with result", "unit entered failed state", "failed to start"]):
        if not any(skip in line_lower for skip in [".scope", "user@", "man-db", "fstrim", "logrotate"]):
            return {
                "category": "service",
                "emoji": "🔴",
                "title": "SERVIS: Servis Ishlamay Qoldi (Failed)",
                "summary": _extract_log_summary("service", line),
                "severity": "HIGH",
                "source": source,
                "text": line,
            }

    if "service" in config.WATCH_LOG_CATEGORIES and not is_journalctl:
        if "started " in line_lower and any(k in line_lower for k in ["service", "systemd", "server", "daemon"]):
            return {
                "category": "service",
                "emoji": "🟢",
                "title": "SERVIS: Servis Ishga Tushdi (Started)",
                "summary": _extract_log_summary("service", line),
                "severity": "INFO",
                "source": source,
                "text": line,
            }
        if "stopped " in line_lower and any(k in line_lower for k in ["service", "systemd", "server", "daemon"]):
            return {
                "category": "service",
                "emoji": "⚪️",
                "title": "SERVIS: Servis To'xtatildi (Stopped)",
                "summary": _extract_log_summary("service", line),
                "severity": "WARNING",
                "source": source,
                "text": line,
            }

    # 4. XATOLIKLAR VA AVARIYALAR (ERROR)
    # Journalctl dagi tasodifiy fon dasturlarining mayda 'error:' satrlarini emas, ilova loglari yoki jiddiy crashlarni olish
    if "error" in config.WATCH_LOG_CATEGORIES:
        if is_journalctl:
            error_kws = [
                "segmentation fault",
                "core dumped",
                "traceback (most recent call last)",
            ]
        else:
            error_kws = [
                "[error]",
                "error:",
                "critical:",
                "fatal:",
                "exception:",
                "traceback (most recent call last)",
                "segmentation fault",
                "core dumped",
            ]
        if any(kw in line_lower for kw in error_kws):
            return {
                "category": "error",
                "emoji": "🔴",
                "title": "XATOLIK: Dastur yoki Tizim Xatosi",
                "summary": "",
                "severity": "HIGH",
                "source": source,
                "text": line,
            }

    # 5. OGOHLANTIRISHLAR (WARNING) - faqat ilova log fayllaridan
    if "warning" in config.WATCH_LOG_CATEGORIES and not is_journalctl:
        if any(kw in line_lower for kw in [
            "[warn]",
            "[warning]",
            "warning:",
            "permission denied",
            "access denied",
            "connection refused",
            "connection timed out",
            "network is unreachable",
        ]):
            return {
                "category": "warning",
                "emoji": "🟡",
                "title": "OGOHLANTIRISH: Tizim Ogohlantirishi",
                "summary": "",
                "severity": "WARNING",
                "source": source,
                "text": line,
            }

    # 6. MUHIM OPERATSIYALAR VA AMALLAR (ACTION) - faqat ilova log fayllaridan
    if "action" in config.WATCH_LOG_CATEGORIES and not is_journalctl:
        if any(kw in line_lower for kw in [
            "[deploy]",
            "[backup]",
            "[cron]",
            "[migration]",
            "installed:",
            "upgraded:",
            "erased:",
            "git pull",
            "docker run",
            "docker stop",
        ]):
            return {
                "category": "action",
                "emoji": "📦",
                "title": "HARAKAT: Muhim Operatsiya Bajarildi",
                "summary": "",
                "severity": "INFO",
                "source": source,
                "text": line,
            }

    # 7. FOYDALANUVCHI MAXSUS KALIT SO'ZLARI (CUSTOM KEYWORDS) - ilova loglarida
    if config.CUSTOM_LOG_KEYWORDS and not is_journalctl:
        for kw in config.CUSTOM_LOG_KEYWORDS:
            if kw in line_lower:
                return {
                    "category": "custom",
                    "emoji": "📌",
                    "title": f"MAXSUS HARAKAT: «{kw}» bo'yicha hodisa",
                    "summary": "",
                    "severity": "NOTICE",
                    "source": source,
                    "text": line,
                }

    return None


# =====================================================================
# JOURNALCTL BILAN ISHLASH (SYSTEM-WIDE EVENT STREAM)
# =====================================================================
def get_journalctl_cursor() -> str | None:
    """Systemd journalctl ning hozirgi oxirgi kursorini olish."""
    if not config.ENABLE_JOURNALCTL:
        return None
    try:
        res = subprocess.run(
            ["journalctl", "-n", "1", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout.strip().split("\n")[-1])
            return data.get("__CURSOR")
    except Exception:
        pass
    return None


def _format_journalctl_json_line(obj: dict) -> str:
    """Journalctl JSON obyektini tahlil qilish uchun standart matn ko'rinishiga keltirish."""
    msg = obj.get("MESSAGE", "")
    if isinstance(msg, list):
        msg = bytes(msg).decode("utf-8", errors="replace")
    ident = obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or "system"
    pid = obj.get("_PID")
    if ident == "systemd" and pid:
        ident = f"systemd[{pid}]"
    return f"{ident}: {msg}" if ident else str(msg)


def fetch_journalctl_events_after(cursor: str, max_entries: int = 40) -> tuple[list[dict], str | None]:
    """
    Kursor orqali oxirgi marta o'qilgandan so'ng yuz bergan yangi muhim tizim hodisalarini o'qish.
    """
    if not config.ENABLE_JOURNALCTL or not cursor:
        return [], cursor

    cmd = ["journalctl", f"--after-cursor={cursor}", "-n", str(max_entries), "-o", "json"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
        if res.returncode != 0 or not res.stdout.strip():
            return [], cursor

        new_entries = []
        last_cursor = cursor
        for raw_item in res.stdout.strip().split("\n"):
            if not raw_item.strip():
                continue
            try:
                obj = json.loads(raw_item)
                last_cursor = obj.get("__CURSOR", last_cursor)
                if _is_system_journal_entry_ignored(obj):
                    continue

                line = _format_journalctl_json_line(obj)
                classified = classify_log_entry(line, source="journalctl")
                if classified:
                    new_entries.append(classified)
            except Exception:
                continue

        return new_entries, last_cursor
    except Exception as e:
        logger.debug(f"Journalctl o'qishda xatolik: {e}")
        return [], cursor


# =====================================================================
# LOGLARNI O'QISH VA STATISTIKA
# =====================================================================
def get_recent_categorized_logs(category: str = "all", limit: int = 15) -> str:
    """
    Serverdagi so'nggi muhim va tushunarli harakatlarni o'qib, chiroyli ro'yxat ko'rinishida qaytarish.
    """
    raw_lines = []

    # 1. Log fayllardan o'qiymiz
    for f_path in config.WATCH_LOG_FILES:
        if os.path.exists(f_path):
            try:
                with open(f_path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                    for l in lines[-limit * 2:]:
                        raw_lines.append((l.strip(), os.path.basename(f_path)))
            except Exception:
                pass

    # 2. Journalctl dan (shovqinli user sessiyalarini filtrlab) oxirgi hodisalarni qo'shamiz
    if config.ENABLE_JOURNALCTL:
        try:
            res = subprocess.run(
                ["journalctl", "-n", "200", "-o", "json", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode == 0 and res.stdout.strip():
                for raw_item in res.stdout.strip().splitlines():
                    if not raw_item.strip():
                        continue
                    try:
                        obj = json.loads(raw_item)
                        if _is_system_journal_entry_ignored(obj):
                            continue
                        raw_lines.append((_format_journalctl_json_line(obj), "journalctl"))
                    except Exception:
                        continue
        except Exception:
            pass

    if not raw_lines:
        return "ℹ️ Hozircha muhim server hodisalari topilmadi."

    matched_logs = []
    for line, src in raw_lines:
        classified = classify_log_entry(line, source=src)
        if classified:
            if category == "all" or classified["category"] == category:
                matched_logs.append(classified)

    if not matched_logs:
        return "ℹ️ Hozircha bu kategoriya bo'yicha muhim hodisalar qayd etilmagan (shovqinlar filtrlangan)."

    formatted_items = []
    for item in matched_logs[-limit:]:
        short_text = item["text"]
        if len(short_text) > 140:
            short_text = short_text[:140] + "..."
        summary = item.get("summary")
        summary_line = f"\n💬 <i>{html.escape(summary)}</i>" if summary else ""
        formatted_items.append(
            f"{item['emoji']} <b>{html.escape(item['title'])}</b>{summary_line}\n"
            f"<code>{html.escape(short_text)}</code>"
        )

    return "\n\n".join(formatted_items)


def append_test_activity_log(category: str = "security", custom_message: str = "") -> str:
    """
    Turli server harakatlarini (SSH, Sudo, Servis, Xatolik, Deploy) sinash uchun test logi yozish.
    """
    log_dir = os.path.join(os.path.dirname(__file__), "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "server_activity.log")

    now_str = datetime.now(ZoneInfo(config.TIMEZONE)).strftime("%Y-%m-%d %H:%M:%S")

    sample_templates = {
        "security": f"[{now_str}] sshd[4912]: Failed password for root from 192.168.1.140 port 54210 ssh2",
        "ssh_ok": f"[{now_str}] sshd[4915]: Accepted publickey for admin from 192.168.1.50 port 51120 ssh2",
        "sudo": f"[{now_str}] sudo: iamwebdev : TTY=pts/0 ; COMMAND=/usr/bin/systemctl restart nginx",
        "service": f"[{now_str}] systemd[1]: Started Nginx HTTP and reverse proxy server.",
        "error": f"[{now_str}] [ERROR] [BackendAPI] DatabaseConnectionError: Connection to database socket failed.",
        "warning": f"[{now_str}] [WARN] [Proxy] High latency detected on upstream server (timeout: 5000ms).",
        "action": f"[{now_str}] [DEPLOY] Application version v3.4.0 deployed successfully by CI/CD pipeline.",
    }

    log_line = custom_message or sample_templates.get(category, sample_templates["security"])
    log_line = log_line.strip() + "\n"

    with open(log_file, "a", encoding="utf-8") as f:
        f.write(log_line)

    return log_file
