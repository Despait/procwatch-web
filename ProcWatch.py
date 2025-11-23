#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ProcWatch — монолитный форензик-сканер процессов с эвристиками, отчетами и интеграциями.

Функции:
- Сканирование процессов (кросс-вью) и эвристический анализ (маскировка, suspicious cmdline, orphan ppid и т.д.)
- Проверка Windows-подписей (Authenticode), сопоставление слушателей через PowerShell
- Linux: auditd (EXECVE/SETUID), journalctl
- Форензика: SHA256 бинарников и модулей, сетевые записи, опциональные дампы памяти (Windows/Linux)
- Volatility3: простая обёртка для анализа .dmp/.core
- Извлечение конфигураций malware: AgentTesla, Remcos, FormBook (упрощённые эвристики по строкам дампа)
- Анализ DLL целостности для системных процессов Windows (эврис1тика)
- HTML/JSON отчёты, граф-процесстрей в DOT
- Мониторинг «вспышечных» процессов (burst detector)

Зависимости: psutil, rich
Опционально: PowerShell (Windows), auditd/journalctl (Linux), gdb (Linux), volatility3 (CLI), Graphviz (для визуализации DOT в PNG, внешняя утилита dot)
"""

import os
import re
import sys
import time
import json
import hashlib
import platform
import subprocess
import shutil
from pathlib import Path
from typing import Dict, Any, List, Optional, Set
import sqlite3
import datetime

import psutil
from rich.console import Console
from rich.table import Table
from rich import box

class ProcWatchConfig:
    """Класс для хранения глобальных конфигураций и правил."""
    def __init__(self):
        self.IS_WINDOWS = platform.system().lower().startswith("win")
        self.IS_LINUX = platform.system().lower().startswith("lin")
        self.SYSTEM32_NAMES = {"svchost.exe", "lsass.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "csrss.exe"}
        self.SUSPICIOUS_CMD_KEYWORDS = {"mimikatz", "powershell -enc", "rundll32", "regsvr32", "wscript", "cscript", "cmd.exe /c", "net use", "certutil", "bitsadmin"}
        self.SUS_DIRS_WIN = [r"\\appdata\\", r"\\temp\\", r"\\users\\public\\", r"\\programdata\\", r"\\downloads\\", r"\\windows\\temp\\"]
        self.SUS_DIRS_NIX = ["/tmp/", "/dev/shm/", "/var/tmp/"]
        self.SYSTEM32_HINT = r"\\windows\\system32\\"
        self.NAME_MIMIC_REGEX = re.compile(r"^(?:svhost|scvhost|expl0rer|lsaas|winlogin|taskhst|system32)$", re.I)
        self.WEIRD_SPACE_UNICODE = re.compile(r"[\u200b-\u200f\u2060\u3000]")
        self.PARENT_CHILD_MISMATCH: Dict[str, List[str]] = {
            "svchost.exe": ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "rundll32.exe"],
            "lsass.exe": ["cmd.exe", "powershell.exe"],
            "services.exe": ["cmd.exe", "powershell.exe"],
            "explorer.exe": ["lsass.exe", "smss.exe", "winlogon.exe"],
            "bash": ["systemd", "journald", "rsyslogd"],
        }

class UtilityMixin:
    """Миксин с утилитарными методами."""
    @staticmethod
    def sha256_file(path: Optional[str]) -> Optional[str]:
        if not path or not os.path.isfile(path):
            return None
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

    @staticmethod
    def powershell_json(cmd: str, timeout: int = 20) -> Any:
        if not platform.system().lower().startswith("win"):
            return None
        ps = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd]
        try:
            out = subprocess.run(ps, capture_output=True, text=True, timeout=timeout, check=True)
            txt = (out.stdout or "").strip()
            if not txt:
                return None
            return json.loads(txt)
        except Exception:
            return None

    @staticmethod
    def safe_get(proc, attr, default=None):
        try:
            return getattr(proc, attr)()
        except Exception:
            return default

    @staticmethod
    def risk_order(r: str) -> int:
        return {"LOW": 0, "MEDIUM": 1, "HIGH": 2}.get(r, 0)

class ProcessLister:
    """Класс для получения списков PID из разных источников."""
    def list_psutil_pids(self) -> Set[int]:
        try:
            return set(psutil.pids())
        except Exception:
            return set()

    def list_procfs_pids(self) -> Set[int]:
        if not platform.system().lower().startswith("lin"):
            return set()
        try:
            return {int(d) for d in os.listdir("/proc") if d.isdigit()}
        except Exception:
            return set()

    def list_ps_command_pids(self) -> Set[int]:
        if not platform.system().lower().startswith("lin"):
            return set()
        try:
            out = subprocess.run(["ps", "-eo", "pid"], capture_output=True, text=True, check=True).stdout
            return {int(x.strip()) for x in out.splitlines()[1:] if x.strip().isdigit()}
        except Exception:
            return set()

    def list_tasklist_pids(self) -> Set[int]:
        if not platform.system().lower().startswith("win"):
            return set()
        try:
            out = subprocess.run(["tasklist", "/fo", "CSV", "/nh"], capture_output=True, text=True, check=True).stdout
            pids = set()
            for line in out.splitlines():
                if not line.strip():
                    continue
                parts = [p.strip().strip('"') for p in line.split(",")]
                if len(parts) >= 2 and parts[1].isdigit():
                    pids.add(int(parts[1]))
            return pids
        except Exception:
            return set()

    def crossview_sets(self) -> Dict[str, List[int]]:
        res = {"psutil": sorted(self.list_psutil_pids()),
               "alt": []}
        if platform.system().lower().startswith("lin"):
            res["alt"] = sorted((self.list_procfs_pids() | self.list_ps_command_pids()))
        elif platform.system().lower().startswith("win"):
            res["alt"] = sorted(self.list_tasklist_pids())
        return res

class ProcessDataCollector(UtilityMixin):
    """Класс для сбора данных о процессах."""
    def get_exe_path(self, proc: psutil.Process) -> Optional[str]:
        path = self.safe_get(proc, "exe")
        if path:
            return path
        if platform.system().lower().startswith("lin"):
            try:
                return os.readlink(f"/proc/{proc.pid}/exe")
            except Exception:
                return None
        return None

    def path_in_suspicious_dir(self, path: Optional[str], config: ProcWatchConfig) -> bool:
        if not path:
            return True
        if config.IS_WINDOWS:
            low = path.lower().replace("/", "\\")
            return any(s in low for s in config.SUS_DIRS_WIN)
        else:
            return any(str(path).startswith(d) for d in config.SUS_DIRS_NIX)

    def suspicious_name(self, name: str, exe_path: Optional[str], config: ProcWatchConfig) -> bool:
        if not name:
            return True
        if config.NAME_MIMIC_REGEX.search(name) or config.WEIRD_SPACE_UNICODE.search(name):
            return True
        if config.IS_WINDOWS and exe_path and name.lower() in config.SYSTEM32_NAMES:
            if config.SYSTEM32_HINT not in exe_path.lower().replace("/", "\\"):
                return True
        return False

    def empty_or_short_cmdline(self, cmd: List[str]) -> bool:
        if not cmd:
            return True
        return len(" ".join(cmd).strip()) < 2

    def parent_missing(self, ppid: int, pid_set: Set[int]) -> bool:
        return ppid > 1 and ppid not in pid_set

    def is_deleted_linux_exe(self, path: Optional[str], config: ProcWatchConfig) -> bool:
        return bool(config.IS_LINUX and path and "(deleted)" in path)

    def inode_link_info_linux(self, pid: int, config: ProcWatchConfig) -> Optional[Dict[str, Any]]:
        if not config.IS_LINUX:
            return None
        try:
            st = os.stat(f"/proc/{pid}/exe")
            return {"st_ino": st.st_ino, "st_nlink": st.st_nlink, "size": st.st_size}
        except Exception:
            return None

    def net_listeners_psutil(self, proc: psutil.Process) -> int:
        try:
            conns = proc.connections(kind="inet")
            return sum(1 for c in conns if c.status == psutil.CONN_LISTEN)
        except Exception:
            return 0

    def collect_snapshot(self) -> Dict[int, Dict[str, Any]]:
        pid_set = set(psutil.pids())
        snap: Dict[int, Dict[str, Any]] = {}
        for pid in pid_set:
            try:
                p = psutil.Process(pid)
                info = {
                    "pid": pid,
                    "ppid": self.safe_get(p, "ppid", 0),
                    "name": self.safe_get(p, "name", "") or "",
                    "exe": self.get_exe_path(p),
                    "cmdline": self.safe_get(p, "cmdline", []) or [],
                    "username": self.safe_get(p, "username", "") or "",
                    "create_time": self.safe_get(p, "create_time", 0.0) or 0.0,
                    "cpu_percent": p.cpu_percent(interval=0.0),
                    "memory_rss": self.safe_get(p, "memory_info").rss if self.safe_get(p, "memory_info") else 0,
                    "listeners": self.net_listeners_psutil(p),
                    "remote_endpoints": [],
                }
                try:
                    conns = p.connections(kind="inet")
                    rems = []
                    for c in conns:
                        if c.raddr and c.status == psutil.CONN_ESTABLISHED:
                            rems.append(f"{c.raddr.ip}:{c.raddr.port}")
                    info["remote_endpoints"] = sorted(list(set(rems)))[:50]
                except Exception:
                    pass
                snap[pid] = info
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return snap

class PlatformEnricher(UtilityMixin):
    """Класс для обогащения данных платформо-зависимыми источниками."""
    def get_authenticode(self, file_path: str) -> Optional[Dict[str, Any]]:
        if not platform.system().lower().startswith("win") or not file_path or not os.path.isfile(file_path):
            return None
        esc = file_path.replace("'", "''")
        cmd = f"(Get-AuthenticodeSignature -FilePath '{esc}' | Select-Object Status,StatusMessage,SignerCertificate | ConvertTo-Json -Compress)"
        obj = self.powershell_json(cmd)
        if not obj:
            return None
        cert = obj.get("SignerCertificate") if isinstance(obj, dict) else None
        cert_info = None
        if isinstance(cert, dict):
            cert_info = {k: cert.get(k) for k in ("Subject","Issuer","NotAfter","Thumbprint")}
        return {"Status": obj.get("Status"), "StatusMessage": obj.get("StatusMessage"), "Certificate": cert_info}

    def windows_fw_listeners(self) -> Dict[int, int]:
        if not platform.system().lower().startswith("win"):
            return {}
        cmd = "(Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress)"
        obj = self.powershell_json(cmd)
        if not obj:
            return {}
        if isinstance(obj, dict):
            obj = [obj]
        mp: Dict[int, int] = {}
        for it in obj:
            try:
                pid = int(it.get("OwningProcess") or 0)
                mp[pid] = mp.get(pid, 0) + 1
            except Exception:
                continue
        return mp

    def auditd_recent_pids(self, minutes: int = 30) -> Dict[int, Dict[str, Any]]:
        if not platform.system().lower().startswith("lin"):
            return {}
        res: Dict[int, Dict[str, Any]] = {}
        try:
            rng = f"now-{minutes}m"
            out = subprocess.run(["ausearch", "-m", "EXECVE,SETUID,SETRESUID", "-ts", rng],
                                 capture_output=True, text=True, check=False)
            txt = out.stdout
            for line in txt.splitlines():
                if "pid=" in line:
                    for token in line.strip().split():
                        if token.startswith("pid="):
                            try:
                                pid = int(token.split("=")[1])
                                res.setdefault(pid, {"execve": 0, "setuid": 0})
                                if "EXECVE" in line:
                                    res[pid]["execve"] += 1
                                if "SETUID" in line or "SETRESUID" in line:
                                    res[pid]["setuid"] += 1
                            except Exception:
                                pass
        except FileNotFoundError:
            return {}
        except Exception:
            return res
        return res

    def journalctl_tail(self, pid: int, lines: int = 20, since_minutes: int = 60) -> List[str]:
        if not platform.system().lower().startswith("lin"):
            return []
        try:
            out = subprocess.run(
                ["journalctl", f"_PID={pid}", "-n", str(lines), "--since", f"now-{since_minutes}m", "-o", "short-iso"],
                capture_output=True, text=True, check=False, timeout=10
            )
            return [ln for ln in out.stdout.splitlines() if ln.strip()][:lines]
        except Exception:
            return []

    def get_modules_hashes(self, proc: psutil.Process, limit: int = 50) -> List[Dict[str, Any]]:
        mods = []
        try:
            if hasattr(proc, "memory_maps"):
                for m in proc.memory_maps():
                    path = getattr(m, "path", "") or ""
                    if path and os.path.isfile(path):
                        mods.append({"path": path, "sha256": self.sha256_file(path)})
                    if len(mods) >= limit:
                        break
        except Exception:
            pass
        return mods

    def enrich_forensics(self, snapshot: Dict[int, Dict[str, Any]],
                         findings: List[Dict[str, Any]],
                         html_limit_logs: int = 10,
                         collect_modules: bool = False,
                         sign_windows: bool = True,
                         config: ProcWatchConfig = None) -> None:
        pid_to_find = {f["pid"]: f for f in findings}
        for pid, base in snapshot.items():
            if pid not in pid_to_find:
                continue
            f = pid_to_find[pid]
            exe = base.get("exe")
            f["exe_sha256"] = self.sha256_file(exe)
            if collect_modules:
                try:
                    p = psutil.Process(pid)
                    f["modules"] = self.get_modules_hashes(p, limit=30)
                except Exception:
                    f["modules"] = []
            if config.IS_WINDOWS and sign_windows and exe and os.path.isfile(exe):
                f["signature"] = self.get_authenticode(exe)
            if config.IS_LINUX:
                f["journal_tail"] = self.journalctl_tail(pid, lines=html_limit_logs, since_minutes=60)

class ProcessAnalyzer(ProcessDataCollector):
    """Класс для эвристического анализа процессов."""
    def is_exec_suspicious(self, cmdline_text: str, config: ProcWatchConfig) -> bool:
        l = cmdline_text.lower()
        return any(k in l for k in config.SUSPICIOUS_CMD_KEYWORDS)

    def analyze_snapshot(self, snapshot: Dict[int, Dict[str, Any]],
                         cross: Dict[str, List[int]],
                         linux_audit: Dict[int, Dict[str, Any]],
                         win_fw_map: Dict[int, int],
                         config: ProcWatchConfig) -> List[Dict[str, Any]]:
        all_pids = set(snapshot.keys())
        alt_pids = set(cross.get("alt", []))
        pid_to_name = {pid: info.get("name", "").lower() for pid, info in snapshot.items()}

        findings = []

        for pid, info in snapshot.items():
            flags = []
            score = 0

            name = info["name"]
            exe = info["exe"]
            cmd = info["cmdline"]
            cmdtxt = " ".join(cmd) if cmd else ""
            ppid = info["ppid"]

            if self.empty_or_short_cmdline(cmd):
                flags.append("empty_cmdline")
                score += 1

            if self.suspicious_name(name, exe, config):
                flags.append("suspicious_name_or_path")
                score += 2

            if self.path_in_suspicious_dir(exe, config):
                flags.append("suspicious_dir")
                score += 2

            if self.is_exec_suspicious(cmdtxt, config):
                flags.append("suspicious_cmd")
                score += 2

            if self.parent_missing(ppid, all_pids):
                flags.append("orphan_ppid")
                score += 1

            if info["listeners"] > 0 and (not name or not exe):
                flags.append("net_listener_without_identity")
                score += 2

            if config.IS_WINDOWS:
                fw_count = win_fw_map.get(pid, 0)
                if fw_count > 0 and (not name or not exe):
                    flags.append("fw_listener_orphan")
                    score += 2

            if alt_pids and (pid not in alt_pids):
                flags.append("not_in_alt_source")
                score += 1

            if config.IS_LINUX:
                if self.is_deleted_linux_exe(exe, config):
                    flags.append("deleted_executable")
                    score += 3
                ino = self.inode_link_info_linux(pid, config)
                if ino and ino.get("st_nlink", 1) == 0:
                    flags.append("st_nlink_zero")
                    score += 2
                if pid in linux_audit:
                    a = linux_audit[pid]
                    if a.get("execve", 0) > 0:
                        flags.append(f"audit_execve:{a.get('execve')}")
                    if a.get("setuid", 0) > 0:
                        flags.append(f"audit_setuid:{a.get('setuid')}")
                        score += 2

            parent_name = pid_to_name.get(ppid, "")
            child_name = (name or "").lower()
            if parent_name and parent_name in config.PARENT_CHILD_MISMATCH:
                if child_name in [c.lower() for c in config.PARENT_CHILD_MISMATCH[parent_name]]:
                    flags.append(f"parent_child_mismatch:{parent_name}->{child_name}")
                    score += 2

            if "flags_monitor" in info:
                flags.extend(info["flags_monitor"])
                score += 1

            risk = "LOW"
            if score >= 6:
                risk = "HIGH"
            elif score >= 3:
                risk = "MEDIUM"

            if score > 0:
                finding = dict(info)
                finding["flags"] = flags
                finding["risk"] = risk
                findings.append(finding)

        alt_only = alt_pids - set(all_pids)
        for pid in sorted(alt_only):
            findings.append({
                "pid": pid,
                "name": "",
                "exe": None,
                "cmdline": [],
                "username": "",
                "ppid": 0,
                "listeners": 0,
                "remote_endpoints": [],
                "flags": ["alt_only_view"],
                "risk": "MEDIUM"
            })
        return findings

class MemoryDumper:
    """Класс для создания дампов памяти."""
    def dump_process_windows(self, pid: int, out_dir: Path) -> Optional[Path]:
        import ctypes
        import ctypes.wintypes as wt
        import msvcrt

        MiniDumpWithFullMemory = 0x00000002
        MiniDumpWithHandleData = 0x00000004
        MiniDumpWithUnloadedModules = 0x00000020
        MiniDumpWithFullMemoryInfo = 0x00000800
        MiniDumpWithThreadInfo = 0x00001000
        MiniDumpScanMemory = 0x00000010
        dump_type = (MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo |
                     MiniDumpWithHandleData | MiniDumpWithUnloadedModules |
                     MiniDumpWithThreadInfo | MiniDumpScanMemory)

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        dbghelp = ctypes.WinDLL('Dbghelp', use_last_error=True)

        OpenProcess = kernel32.OpenProcess
        OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        OpenProcess.restype = wt.HANDLE

        CloseHandle = kernel32.CloseHandle
        CloseHandle.argtypes = [wt.HANDLE]
        CloseHandle.restype = wt.BOOL

        MiniDumpWriteDump = dbghelp.MiniDumpWriteDump
        MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, wt.DWORD, wt.LPVOID, wt.LPVOID, wt.LPVOID]
        MiniDumpWriteDump.restype = wt.BOOL

        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        PROCESS_DUP_HANDLE = 0x0040
        access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE

        hProcess = OpenProcess(access, False, pid)
        if not hProcess:
            return None

        out_dir.mkdir(parents=True, exist_ok=True)
        dump_path = out_dir / f"pid{pid}.dmp"
        fd = os.open(str(dump_path), os.O_CREAT | os.O_TRUNC | os.O_WRONLY | (os.O_BINARY if hasattr(os, "O_BINARY") else 0), 0o644)
        hFile = wt.HANDLE(msvcrt.get_osfhandle(fd))
        ok = MiniDumpWriteDump(hProcess, pid, hFile, dump_type, None, None, None)
        os.close(fd)
        CloseHandle(hProcess)
        if ok:
            return dump_path
        try:
            dump_path.unlink(missing_ok=True)
        except Exception:
            pass
        return None

    def dump_process_linux(self, pid: int, out_dir: Path) -> Optional[Path]:
        base = out_dir / f"pid{pid}"
        try:
            subprocess.run(["gcore", "-o", str(base), str(pid)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            produced = Path(f"{base}.{pid}")
            if produced.exists():
                target = out_dir / f"pid{pid}.core"
                produced.rename(target)
                return target
        except Exception:
            return None
        return None

    def maybe_dump_memory(self, pid: int, out_dir: Path, config: ProcWatchConfig) -> Optional[Path]:
        if config.IS_WINDOWS:
            return self.dump_process_windows(pid, out_dir)
        elif config.IS_LINUX:
            return self.dump_process_linux(pid, out_dir)
        return None

class VolatilityWrapper:
    """Обертка для Volatility3."""
    def volatility_available(self) -> bool:
        return shutil.which("volatility3") is not None or shutil.which("vol.py") is not None

    def run_volatility(self, dump_path: str, profile_hint: Optional[str] = None, windows: bool = True) -> Dict[str, Any]:
        res: Dict[str, Any] = {"dump": dump_path, "results": {}}
        if not os.path.isfile(dump_path) or not self.volatility_available():
            res["error"] = "volatility3 not available or dump not found"
            return res

        if windows:
            plugins = [("windows.pslist", []),
                       ("windows.dlllist", []),
                       ("windows.netscan", [])]
        else:
            plugins = [("linux.pslist", []),
                       ("linux.lsof", []),
                       ("linux.netlist", [])]

        exe = "volatility3" if shutil.which("volatility3") else "vol.py"
        for plug, args in plugins:
            cmd = [exe, "-f", dump_path, plug] + args
            if profile_hint:
                cmd += ["--profile", profile_hint]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
                res["results"][plug] = (p.stdout or "").strip()
            except Exception as e:
                res["results"][plug] = f"error: {e}"
        return res

class MalwareConfigExtractor:
    """Базовый класс для извлечения конфигураций malware."""
    @staticmethod
    def extract_strings(data: bytes, limit=10000) -> List[str]:
        ascii_re = re.compile(rb"[ -~]{6,}")
        utf16_re = re.compile(rb"(?:[ -~]\x00){6,}")
        out = []
        for m in ascii_re.finditer(data):
            out.append(m.group().decode("ascii", "ignore"))
            if len(out) >= limit: break
        for m in utf16_re.finditer(data):
            s = m.group().decode("utf-16le", "ignore")
            out.append(s)
            if len(out) >= limit: break
        return out

    def extract(self, dump_path: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

class AgentTeslaExtractor(MalwareConfigExtractor):
    def extract(self, dump_path: str) -> Optional[Dict[str, Any]]:
        path = Path(dump_path)
        try:
            data = path.read_bytes()
        except Exception:
            return None
        s = self.extract_strings(data)
        host = next((x for x in s if x.lower().startswith(("smtp.", "imap.", "pop."))), None)
        email = next((x for x in s if "@" in x and any(d in x.lower() for d in (".com",".net",".org"))), None)
        pw = next((x for x in s if re.search(r"pass(word)?\s*[:=]", x, re.I)), None)
        return {"family": "AgentTesla", "host": host, "email": email, "password_hint": pw}

class RemcosExtractor(MalwareConfigExtractor):
    def extract(self, dump_path: str) -> Optional[Dict[str, Any]]:
        path = Path(dump_path)
        try:
            data = path.read_bytes()
        except Exception:
            return None
        text = data.decode("latin-1", "ignore")
        c2 = None
        for m in re.finditer(r"(?:https?://)?([a-z0-9\.\-]+):(\d{2,5})", text, re.I):
            c2 = m.group(0)
            if c2: break
        key = next((m.group(1) for m in re.finditer(r"RC4(?:Key|_KEY)\s*[:=]\s*([A-Za-z0-9+/=]{8,})", text)), None)
        return {"family": "Remcos", "c2": c2, "rc4_key_hint": key}

class FormBookExtractor(MalwareConfigExtractor):
    def extract(self, dump_path: str) -> Optional[Dict[str, Any]]:
        path = Path(dump_path)
        try:
            data = path.read_bytes()
        except Exception:
            return None
        text = data.decode("latin-1", "ignore")
        c2 = next((m.group(0) for m in re.finditer(r"https?://[a-z0-9\.\-]+/[A-Za-z0-9/_\-\.]{3,}", text, re.I)), None)
        mutex = next((m.group(1) for m in re.finditer(r"Mutex\s*[:=]\s*([A-Za-z0-9_\-]{6,})", text, re.I)), None)
        return {"family": "FormBook", "c2": c2, "mutex_hint": mutex}

class MalwareExtractorFactory:
    """Фабрика для получения экстракторов malware."""
    @staticmethod
    def get_extractor(family: str) -> MalwareConfigExtractor:
        if family == "AgentTesla":
            return AgentTeslaExtractor()
        elif family == "Remcos":
            return RemcosExtractor()
        elif family == "FormBook":
            return FormBookExtractor()
        raise ValueError(f"Unknown family: {family}")

class DllIntegrityChecker(UtilityMixin):
    """Класс для проверки целостности DLL в Windows."""
    def dll_integrity_check(self, pid: int, config: ProcWatchConfig) -> Dict[str, Any]:
        res = {"pid": pid, "issues": [], "modules": []}
        if not config.IS_WINDOWS:
            return res
        try:
            p = psutil.Process(pid)
            name = (p.name() or "").lower()
            is_system_proc = name in {"svchost.exe", "lsass.exe", "smss.exe", "winlogon.exe", "services.exe"}
            for m in p.memory_maps():
                path = getattr(m, "path", "") or ""
                if not path or not os.path.isfile(path):
                    continue
                low = path.lower().replace("/", "\\")
                mod_info = {"path": path, "system32": config.SYSTEM32_HINT in low, "signed": None}
                if is_system_proc and config.SYSTEM32_HINT not in low:
                    res["issues"].append(f"system_proc_non_system32:{os.path.basename(path)}")
                sig = self.get_authenticode(path)
                mod_info["signed"] = (sig or {}).get("Status")
                if is_system_proc and (not sig or sig.get("Status") != "Valid"):
                    res["issues"].append(f"unsigned_in_system_proc:{os.path.basename(path)}")
                if any(x in low for x in ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\")):
                    res["issues"].append(f"suspicious_dir_module:{os.path.basename(path)}")
                res["modules"].append(mod_info)
        except Exception:
            pass
        return res

class ReportGenerator:
    """Базовый класс для генерации отчетов."""
    def __init__(self, console: Console):
        self.console = console

    def render_console_table(self, findings: List[Dict[str, Any]], min_risk: str = "LOW"):
        filtered = [f for f in findings if UtilityMixin.risk_order(f.get("risk", "LOW")) >= UtilityMixin.risk_order(min_risk)]
        table = Table(title="ProcWatch — подозрительная активность процессов", box=box.SIMPLE_HEAVY)
        table.add_column("PID", justify="right")
        table.add_column("User", overflow="fold")
        table.add_column("Name", overflow="fold")
        table.add_column("Exe", overflow="fold", width=40)
        table.add_column("Flags", overflow="fold", width=36)
        table.add_column("Risk")
        for f in filtered:
            table.add_row(
                str(f.get("pid", "")),
                f.get("username", "") or "",
                f.get("name", "") or "",
                (f.get("exe") or "")[:180],
                ", ".join(f.get("flags", [])),
                f.get("risk", "LOW"),
            )
        self.console.print(table)

class JsonReport(ReportGenerator):
    def save_json_report(self, path: Path,
                         snapshot: Dict[int, Dict[str, Any]],
                         findings: List[Dict[str, Any]],
                         cross: Dict[str, List[int]]) -> Path:
        data = {
            "generated_at": int(time.time()),
            "platform": platform.platform(),
            "snapshot_count": len(snapshot),
            "crossview": cross,
            "findings": findings,
            "snapshot": snapshot,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

class HtmlReport(ReportGenerator):
    def save_html_report(self, path: Path, findings: List[Dict[str, Any]]) -> Path:
        cols = ["pid","username","name","exe","exe_sha256","listeners","remote_endpoints","flags","risk"]
        html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>ProcWatch Report</title>
<style>
body{{font-family:Segoe UI,Roboto,Arial,sans-serif;margin:20px;}}
table{{border-collapse:collapse;width:100%;}}
th,td{{border:1px solid #ddd;padding:6px;font-size:13px;}}
th{{cursor:pointer;background:#f6f6f6;position:sticky;top:0;}}
tr:nth-child(even){{background:#fafafa;}}
.badge{{padding:2px 6px;border-radius:4px;color:#fff;font-weight:600;}}
.risk-LOW{{background:#6c757d;}} .risk-MEDIUM{{background:#fd7e14;}} .risk-HIGH{{background:#dc3545;}}
.flag{{background:#e1f0ff;border:1px solid #b6d4fe;color:#084298;border-radius:4px;padding:1px 4px;margin:2px;display:inline-block;}}
code{{background:#f1f3f5;padding:1px 4px;border-radius:3px;}}
</style></head><body>
<h2>ProcWatch — Отчёт</h2>
<p>Всего находок: <b>{len(findings)}</b>. Время: {time.strftime("%Y-%m-%d %H:%M:%S")}.</p>
<table id="rep"><thead><tr>"""
        for c in cols:
            html += f"<th onclick=\"sortTable('{c}')\">{c}</th>"
        html += "</tr></thead><tbody>"

        def esc(s):
            if s is None: return ""
            t = str(s)
            return t.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

        for f in findings:
            row = {
                "pid": f.get("pid",""),
                "username": f.get("username",""),
                "name": f.get("name",""),
                "exe": f.get("exe",""),
                "exe_sha256": f.get("exe_sha256",""),
                "listeners": f.get("listeners",0),
                "remote_endpoints": ", ".join(f.get("remote_endpoints", [])[:10]),
                "flags": " ".join(f'<span class="flag">{esc(x)}</span>' for x in f.get("flags", [])),
                "risk": f'<span class="badge risk-{f.get("risk","LOW")}">{f.get("risk","LOW")}</span>'
            }
            html += "<tr>" + "".join(
                f"<td>{row[c] if c in {'flags','risk'} else esc(row[c])}</td>" for c in cols
            ) + "</tr>"
        html += """</tbody></table>
<script>
function sortTable(col){
  const idx = Array.from(document.querySelectorAll('#rep th')).findIndex(th=>th.textContent===col);
  const tb = document.querySelector('#rep tbody');
  const rows = Array.from(tb.querySelectorAll('tr'));
  const asc = tb.getAttribute('data-sort') !== col;
  rows.sort((a,b)=>{
    const A=a.children[idx].innerText.trim(), B=b.children[idx].innerText.trim();
    const nA=parseFloat(A), nB=parseFloat(B);
    if(!isNaN(nA) && !isNaN(nB)) return asc? nA-nB : nB-nA;
    return asc? A.localeCompare(B) : B.localeCompare(A);
  });
  tb.innerHTML=''; rows.forEach(r=>tb.appendChild(r)); tb.setAttribute('data-sort', asc?col:'');
}
</script>
</body></html>"""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        return path

class DotReport(ReportGenerator):
    def render_process_tree_dot(self, snapshot: Dict[int, Dict[str, Any]],
                               findings: Dict[int, Dict[str, Any]],
                               out_path: Path) -> Path:
        children = {}
        for pid, info in snapshot.items():
            children.setdefault(info.get("ppid", 0), []).append(pid)

        def node_style(pid: int) -> str:
            risk = findings.get(pid, {}).get("risk", "LOW")
            if risk == "HIGH":
                return 'color="#dc3545", style=filled, fillcolor="#fde2e1"'
            if risk == "MEDIUM":
                return 'color="#fd7e14", style=filled, fillcolor="#fff3cd"'
            return 'color="#6c757d"'

        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("digraph ProcTree {\nrankdir=LR; node [shape=box, fontsize=10];\n")
            for pid, info in snapshot.items():
                label = f'{pid}\\n{info.get("name","")}'
                f.write(f'  n{pid} [label="{label}", {node_style(pid)}];\n')
            for ppid, kids in children.items():
                for kid in kids:
                    f.write(f"  n{ppid} -> n{kid};\n")
            f.write("}\n")
        return out_path

class SQLiteStorage:
    """Простой SQLite-хранилище для пользователей, отчётов и событий (findings)."""
    def __init__(self, db_path: str = "out/procwatch.db"):
        self.db_path = db_path
        p = Path(self.db_path).parent
        p.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        cur = self.conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT,
            created_at INTEGER
        )
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY,
            path TEXT,
            type TEXT,
            generated_at INTEGER,
            snapshot_count INTEGER
        )
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            report_id INTEGER,
            pid INTEGER,
            name TEXT,
            exe TEXT,
            flags TEXT,
            risk TEXT,
            extra TEXT,
            FOREIGN KEY(report_id) REFERENCES reports(id)
        )
        """)
        self.conn.commit()

    def add_user(self, username: str, password: str, role: str = "user") -> int:
        cur = self.conn.cursor()
        now = int(time.time())
        pwhash = hashlib.sha256(password.encode("utf-8")).hexdigest()
        try:
            cur.execute("INSERT INTO users (username,password,role,created_at) VALUES (?,?,?,?)",
                        (username, pwhash, role, now))
            self.conn.commit()
        except sqlite3.IntegrityError:
            cur.execute("SELECT id FROM users WHERE username=?", (username,))
            row = cur.fetchone()
            return int(row["id"]) if row else -1
        return cur.lastrowid

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        r = cur.fetchone()
        return dict(r) if r else None

    def add_report(self, path: str, rtype: str, generated_at: int, snapshot_count: int) -> int:
        cur = self.conn.cursor()
        cur.execute("INSERT INTO reports (path,type,generated_at,snapshot_count) VALUES (?,?,?,?)",
                    (path, rtype, generated_at, snapshot_count))
        self.conn.commit()
        return cur.lastrowid

    def add_event(self, report_id: int, pid: int, name: str, exe: Optional[str], flags: str, risk: str, extra: Optional[str] = None) -> int:
        cur = self.conn.cursor()
        cur.execute("INSERT INTO events (report_id,pid,name,exe,flags,risk,extra) VALUES (?,?,?,?,?,?,?)",
                    (report_id, pid, name, exe, flags, risk, extra))
        self.conn.commit()
        return cur.lastrowid


class MonitorMode:
    """Класс для режима мониторинга."""
    def __init__(self, collector: ProcessDataCollector, console: Console):
        self.collector = collector
        self.console = console

    def monitor_mode(self, duration: int, interval: float) -> Dict[int, Dict[str, Any]]:
        seen: Dict[int, Dict[str, Any]] = {}
        appearances: Dict[int, int] = {}
        end = time.time() + duration
        self.console.print(f"[cyan]Мониторинг {duration}s, шаг {interval}s[/cyan]")
        while time.time() < end:
            s = self.collector.collect_snapshot()
            for pid, info in s.items():
                appearances[pid] = appearances.get(pid, 0) + 1
                if pid not in seen:
                    seen[pid] = info
            time.sleep(interval)

        total_ticks = max(1, int(duration / max(interval, 0.1)))
        for pid, cnt in appearances.items():
            if pid in seen and cnt <= max(1, total_ticks // 5):
                seen[pid].setdefault("flags_monitor", []).append("short_lived")
        return seen

class ProcWatch(ProcessAnalyzer, PlatformEnricher, ProcessLister, DllIntegrityChecker, MemoryDumper):
    """Основной класс ProcWatch, интегрирующий все компоненты."""
    def __init__(self):
        self.config = ProcWatchConfig()
        self.console = Console()
        self.report_generator = ReportGenerator(self.console)
        self.json_report = JsonReport(self.console)
        self.html_report = HtmlReport(self.console)
        self.dot_report = DotReport(self.console)
        self.monitor = MonitorMode(self, self.console)
        self.volatility = VolatilityWrapper()
        # Initialize SQLite storage (reports, users, events)
        try:
            self.storage = SQLiteStorage(db_path=str(Path('out') / 'procwatch.db'))
            # create a default admin user if missing (password 'admin')
            if not self.storage.get_user('admin'):
                self.storage.add_user('admin', 'admin', role='admin')
                self.console.print('[green]Создан пользователь admin с паролем admin (рекомендуется изменить).[/green]')
        except Exception as e:
            self.console.print(f"[yellow]Warning: не удалось инициализировать SQLite: {e}[/yellow]")

    def get_user_input(self, prompt: str, default: Any = None, type_cast=str, valid_options: Optional[List[Any]] = None) -> Any:
        """Универсальная функция для получения и валидации пользовательского ввода."""
        while True:
            self.console.print(f"{prompt} {'[' + str(default) + ']' if default is not None else ''}: ", end="")
            user_input = input().strip()
            if not user_input and default is not None:
                return default
            try:
                value = type_cast(user_input)
                if valid_options and value not in valid_options:
                    self.console.print(f"[red]Ошибка: выберите одно из {valid_options}[/red]")
                    continue
                return value
            except ValueError:
                self.console.print(f"[red]Ошибка: введите корректное значение ({type_cast.__name__})[/red]")

    def show_menu(self):
        """Отображает интерактивное меню и возвращает выбранный режим."""
        self.console.print("[bold cyan]=== ProcWatch ===[/bold cyan]")
        self.console.print("Выберите режим работы:")
        self.console.print("1 — Снимок процессов (однократное сканирование)")
        self.console.print("2 — Мониторинг процессов (краткосрочное наблюдение)")
        self.console.print("3 — Анализ дампа памяти (Volatility3)")
        self.console.print("4 — Извлечение конфигурации малвари")
        self.console.print("0 — Выход")
        choice = self.get_user_input("Введите номер режима", type_cast=int, valid_options=[0, 1, 2, 3, 4])
        return choice

    def get_snapshot_params(self):
        """Запрашивает параметры для режима snapshot."""
        params = {}
        params["min_risk"] = self.get_user_input("Минимальный уровень риска (LOW, MEDIUM, HIGH)", default="LOW", valid_options=["LOW", "MEDIUM", "HIGH"])
        params["out_json"] = self.get_user_input("Путь для JSON-отчета", default="out/snapshot.json")
        params["out_html"] = self.get_user_input("Путь для HTML-отчета", default="out/snapshot.html")
        params["tree_dot"] = self.get_user_input("Путь для DOT-графа", default="out/proctree.dot")
        params["modules"] = self.get_user_input("Собирать хеши модулей? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        params["no_sign"] = self.get_user_input("Отключить проверку подписей (Windows)? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        params["audit_mins"] = self.get_user_input("Окно событий auditd (Linux, в минутах)", default=30, type_cast=int)
        params["mem_dump_threshold"] = self.get_user_input("Создавать дампы памяти для риска (NONE, MEDIUM, HIGH)", default="NONE", valid_options=["NONE", "MEDIUM", "HIGH"])
        params["mem_out"] = self.get_user_input("Директория для дампов памяти", default="out/memdumps")
        params["dll_check"] = self.get_user_input("Проверять целостность DLL (Windows)? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        return params

    def get_monitor_params(self):
        """Запрашивает параметры для режима monitor."""
        params = {}
        params["duration"] = self.get_user_input("Длительность мониторинга (в секундах)", default=30, type_cast=int)
        params["interval"] = self.get_user_input("Интервал между снимками (в секундах)", default=1.0, type_cast=float)
        params["min_risk"] = self.get_user_input("Минимальный уровень риска (LOW, MEDIUM, HIGH)", default="LOW", valid_options=["LOW", "MEDIUM", "HIGH"])
        params["out_json"] = self.get_user_input("Путь для JSON-отчета", default="out/monitor.json")
        params["out_html"] = self.get_user_input("Путь для HTML-отчета", default="out/monitor.html")
        params["tree_dot"] = self.get_user_input("Путь для DOT-графа", default="out/proctree.dot")
        params["modules"] = self.get_user_input("Собирать хеши модулей? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        params["no_sign"] = self.get_user_input("Отключить проверку подписей (Windows)? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        params["audit_mins"] = self.get_user_input("Окно событий auditd (Linux, в минутах)", default=15, type_cast=int)
        params["mem_dump_threshold"] = self.get_user_input("Создавать дампы памяти для риска (NONE, MEDIUM, HIGH)", default="NONE", valid_options=["NONE", "MEDIUM", "HIGH"])
        params["mem_out"] = self.get_user_input("Директория для дампов памяти", default="out/memdumps")
        params["dll_check"] = self.get_user_input("Проверять целостность DLL (Windows)? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        return params

    def get_vol_params(self):
        """Запрашивает параметры для режима vol."""
        params = {}
        params["file"] = self.get_user_input("Путь к файлу дампа (.dmp/.core)")
        params["win"] = self.get_user_input("Дамп для Windows? (y/n)", default="n", valid_options=["y", "n"]) == "y"
        params["profile"] = self.get_user_input("Подсказка профиля Volatility3 (оставьте пустым, если не требуется)", default=None)
        params["out_json"] = self.get_user_input("Путь для JSON-отчета", default="out/volatility.json")
        return params

    def get_extract_params(self):
        """Запрашивает параметры для режима extract."""
        params = {}
        params["file"] = self.get_user_input("Путь к файлу дампа (.dmp/.core)")
        params["family"] = self.get_user_input("Тип малвари (AgentTesla, Remcos, FormBook)", valid_options=["AgentTesla", "Remcos", "FormBook"])
        params["out_json"] = self.get_user_input("Путь для JSON-отчета", default="out/malconf.json")
        return params

    def run(self):
        """Основной метод запуска программы с интерактивным меню."""
        while True:
            choice = self.show_menu()
            if choice == 0:
                self.console.print("[green]Выход из программы[/green]")
                break

            if choice == 1:  # Snapshot
                params = self.get_snapshot_params()
                snapshot = self.collect_snapshot()
                cross = self.crossview_sets()
                linux_audit = self.auditd_recent_pids(params["audit_mins"]) if self.config.IS_LINUX else {}
                win_fw_map = self.windows_fw_listeners() if self.config.IS_WINDOWS else {}
                findings = self.analyze_snapshot(snapshot, cross, linux_audit, win_fw_map, self.config)

                if self.config.IS_WINDOWS and params["dll_check"]:
                    for f in findings:
                        res = self.dll_integrity_check(f["pid"], self.config)
                        if res.get("issues"):
                            f.setdefault("flags", []).extend([f"dll:{x}" for x in res["issues"]])
                            if any(x.startswith(("unsigned_in_system_proc", "system_proc_non_system32")) for x in res["issues"]):
                                f["risk"] = "HIGH" if f.get("risk") == "MEDIUM" else f.get("risk", "HIGH")
                        f["dll_integrity"] = res

                self.enrich_forensics(snapshot, findings, html_limit_logs=10,
                                      collect_modules=params["modules"],
                                      sign_windows=not params["no_sign"],
                                      config=self.config)

                if params["mem_dump_threshold"] != "NONE":
                    out_dir = Path(params["mem_out"])
                    for f in findings:
                        if UtilityMixin.risk_order(f.get("risk", "LOW")) >= UtilityMixin.risk_order(params["mem_dump_threshold"]):
                            dp = self.maybe_dump_memory(f["pid"], out_dir, self.config)
                            if dp:
                                f["mem_dump"] = str(dp)

                self.report_generator.render_console_table(findings, min_risk=params["min_risk"])
                json_path = self.json_report.save_json_report(Path(params["out_json"]), snapshot, findings, cross)
                html_path = self.html_report.save_html_report(Path(params["out_html"]), findings)
                self.console.print(f"[green]JSON: {json_path}[/green]")
                self.console.print(f"[green]HTML: {html_path}[/green]")
                # Persist report and findings to SQLite (if available)
                try:
                    if hasattr(self, 'storage') and self.storage:
                        rep_id = self.storage.add_report(str(json_path), 'snapshot', int(time.time()), len(findings))
                        for f in findings:
                            extra = {k: v for k, v in f.items() if k not in ('pid', 'name', 'exe', 'flags', 'risk')}
                            self.storage.add_event(rep_id, int(f.get('pid', 0)), f.get('name', ''), f.get('exe', None), json.dumps(f.get('flags', []), ensure_ascii=False), f.get('risk', 'LOW'), json.dumps(extra, ensure_ascii=False))
                        self.console.print(f"[green]Отчёт сохранён в БД id={rep_id}[/green]")
                except Exception as e:
                    self.console.print(f"[yellow]Не удалось сохранить отчёт в БД: {e}[/yellow]")

                try:
                    find_index = {f["pid"]: f for f in findings}
                    dot_path = self.dot_report.render_process_tree_dot(snapshot, find_index, Path(params["tree_dot"]))
                    self.console.print(f"[green]DOT граф: {dot_path}[/green] (рендер через: dot -Tpng {dot_path} -o out/proctree.png)")
                except Exception as e:
                    self.console.print(f"[yellow]Не удалось создать граф DOT: {e}[/yellow]")

            elif choice == 2:  # Monitor
                params = self.get_monitor_params()
                snapshot = self.monitor.monitor_mode(params["duration"], params["interval"])
                cross = self.crossview_sets()
                linux_audit = self.auditd_recent_pids(params["audit_mins"]) if self.config.IS_LINUX else {}
                win_fw_map = self.windows_fw_listeners() if self.config.IS_WINDOWS else {}
                findings = self.analyze_snapshot(snapshot, cross, linux_audit, win_fw_map, self.config)

                if self.config.IS_WINDOWS and params["dll_check"]:
                    for f in findings:
                        res = self.dll_integrity_check(f["pid"], self.config)
                        if res.get("issues"):
                            f.setdefault("flags", []).extend([f"dll:{x}" for x in res["issues"]])
                            if any(x.startswith(("unsigned_in_system_proc", "system_proc_non_system32")) for x in res["issues"]):
                                f["risk"] = "HIGH" if f.get("risk") == "MEDIUM" else f.get("risk", "HIGH")
                        f["dll_integrity"] = res

                self.enrich_forensics(snapshot, findings, html_limit_logs=10,
                                      collect_modules=params["modules"],
                                      sign_windows=not params["no_sign"],
                                      config=self.config)

                if params["mem_dump_threshold"] != "NONE":
                    out_dir = Path(params["mem_out"])
                    for f in findings:
                        if UtilityMixin.risk_order(f.get("risk", "LOW")) >= UtilityMixin.risk_order(params["mem_dump_threshold"]):
                            dp = self.maybe_dump_memory(f["pid"], out_dir, self.config)
                            if dp:
                                f["mem_dump"] = str(dp)

                self.report_generator.render_console_table(findings, min_risk=params["min_risk"])
                json_path = self.json_report.save_json_report(Path(params["out_json"]), snapshot, findings, cross)
                html_path = self.html_report.save_html_report(Path(params["out_html"]), findings)
                self.console.print(f"[green]JSON: {json_path}[/green]")
                self.console.print(f"[green]HTML: {html_path}[/green]")
                # Persist report and findings to SQLite (if available)
                try:
                    if hasattr(self, 'storage') and self.storage:
                        rep_id = self.storage.add_report(str(json_path), 'monitor', int(time.time()), len(findings))
                        for f in findings:
                            extra = {k: v for k, v in f.items() if k not in ('pid', 'name', 'exe', 'flags', 'risk')}
                            self.storage.add_event(rep_id, int(f.get('pid', 0)), f.get('name', ''), f.get('exe', None), json.dumps(f.get('flags', []), ensure_ascii=False), f.get('risk', 'LOW'), json.dumps(extra, ensure_ascii=False))
                        self.console.print(f"[green]Отчёт сохранён в БД id={rep_id}[/green]")
                except Exception as e:
                    self.console.print(f"[yellow]Не удалось сохранить отчёт в БД: {e}[/yellow]")

                try:
                    find_index = {f["pid"]: f for f in findings}
                    dot_path = self.dot_report.render_process_tree_dot(snapshot, find_index, Path(params["tree_dot"]))
                    self.console.print(f"[green]DOT граф: {dot_path}[/green] (рендер через: dot -Tpng {dot_path} -o out/proctree.png)")
                except Exception as e:
                    self.console.print(f"[yellow]Не удалось создать граф DOT: {e}[/yellow]")

            elif choice == 3:  # Volatility
                params = self.get_vol_params()
                res = self.volatility.run_volatility(params["file"], profile_hint=params["profile"], windows=params["win"])
                out = Path(params["out_json"])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
                self.console.print(f"[green]Volatility отчёт: {out}[/green]")

            elif choice == 4:  # Extract
                params = self.get_extract_params()
                extractor = MalwareExtractorFactory.get_extractor(params["family"])
                conf = extractor.extract(params["file"])
                out = Path(params["out_json"])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps({"file": params["file"], "family": params["family"], "config": conf}, indent=2, ensure_ascii=False), encoding="utf-8")
                self.console.print(f"[green]Malware config отчёт: {out}[/green]")

if __name__ == "__main__":
    app = ProcWatch()
    app.run()
