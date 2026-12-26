from collections.abc import Callable
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import tempfile
import time
from typing import Any

from backend.app.config import BASE_DIR


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _windows_cpu_mem() -> tuple[float | None, float | None]:
    if platform.system().lower() != "windows":
        return None, None
    try:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        ms = MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(ms)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))

        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]

        def _ft_int(f: FILETIME) -> int:
            return (f.dwHighDateTime << 32) | f.dwLowDateTime

        def _sys_times() -> tuple[int, int, int]:
            idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
            ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
            return _ft_int(idle), _ft_int(kernel), _ft_int(user)

        i1, k1, u1 = _sys_times()
        time.sleep(0.08)
        i2, k2, u2 = _sys_times()
        tot = (k2 - k1) + (u2 - u1)
        cpu = round(100.0 * (tot - (i2 - i1)) / max(tot, 1), 1)
        return max(0.0, min(100.0, cpu)), float(ms.dwMemoryLoad)
    except Exception:
        return None, None


def get_live_host_metrics() -> dict[str, Any]:
    """Collect real read-only host OS telemetry (CPU, RAM, Disk) from the local machine."""
    cpu_pct, mem_pct = _windows_cpu_mem()
    try:
        import psutil  # type: ignore

        if cpu_pct is None:
            cpu_pct = float(psutil.cpu_percent(interval=0.05))
        if mem_pct is None:
            mem_pct = float(psutil.virtual_memory().percent)
    except Exception:
        pass

    du = shutil.disk_usage(str(BASE_DIR))
    disk_pct = round((du.used / max(du.total, 1)) * 100.0, 1)
    disk_free_gb = round(du.free / (1024**3), 1)
    disk_total_gb = round(du.total / (1024**3), 1)

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_pct": cpu_pct if cpu_pct is not None else 0.0,
        "mem_pct": mem_pct if mem_pct is not None else 0.0,
        "disk_pct": disk_pct,
        "disk_free_gb": disk_free_gb,
        "disk_total_gb": disk_total_gb,
        "collected_at": _utc_now(),
    }


class SandboxTargetManager:
    """Safe, isolated on-disk sandbox target for real log reading, file purge, scaling, and rollback."""

    def __init__(self, root_dir: Path | None = None) -> None:
        default_root = (BASE_DIR / "backend" / "sandbox_target").resolve()
        candidate = (root_dir or default_root).resolve()
        if root_dir is None and candidate != default_root:
            raise ValueError("SandboxTargetManager root must stay within backend/sandbox_target")
        self.root = candidate
        self.logs_dir = self.root / "logs"
        self.backups_dir = self.root / "backups"
        self.state_file = self.root / "state.json"
        self.main_log = self.logs_dir / "sandbox.log"
        self.ensure_initialized()

    def ensure_initialized(self) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        if not self.main_log.exists():
            self.main_log.write_text(
                f"{_utc_now()} [sandbox-target] INFO Sandbox target initialized cleanly.\n",
                encoding="utf-8",
            )
        if not self.state_file.exists():
            self._write_state({
                "service": "sandbox-target",
                "worker_healthy": True,
                "cpu_pct": 18.0,
                "error_rate_pct": 0.0,
                "replica_count": 3,
                "tls_valid": 1,
                "last_fault": None,
                "updated_at": _utc_now(),
            })

    def _read_state(self) -> dict[str, Any]:
        self.ensure_initialized()
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def _write_state(self, state: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, indent=2)
        fd, tmp_name = tempfile.mkstemp(dir=str(self.root), prefix=".state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                tmp_file.write(payload)
            os.replace(tmp_name, self.state_file)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _append_log(self, level: str, message: str) -> None:
        with self.main_log.open("a", encoding="utf-8") as f:
            f.write(f"{_utc_now()} [sandbox-target] {level} {message}\n")

    def inject_fault(self, fault_type: str = "disk-full") -> dict[str, Any]:
        if fault_type not in ("disk-full", "cpu-spike", "service-crash"):
            raise ValueError(f"Unsupported sandbox fault type: {fault_type}")
        self.ensure_initialized()
        state = self._read_state()
        if fault_type == "disk-full":
            for i in range(1, 13):
                archive = self.logs_dir / f"app-rotated.log.{i}"
                archive.write_text(("DEBUG verbose request trace payload\n" * 350), encoding="utf-8")
            state["worker_healthy"] = True
            state["last_fault"] = "disk-full"
            self._append_log("ERROR", "logrotate skipped 12 stale app-rotated.log.* files in sandbox logs/")
        elif fault_type == "cpu-spike":
            state["cpu_pct"] = 95.4
            state["last_fault"] = "cpu-spike"
            self._append_log("WARN", "worker pool CPU utilization exceeded 95.4% threshold")
        else:
            state["worker_healthy"] = False
            state["error_rate_pct"] = 14.2
            state["last_fault"] = fault_type
            self._append_log("ERROR", f"fault {fault_type} triggered 5xx error spike (14.2%)")

        state["updated_at"] = _utc_now()
        self._write_state(state)
        return self.get_status()

    def read_logs(self, limit: int = 8) -> list[dict[str, str]]:
        self.ensure_initialized()
        lines = [ln.strip() for ln in self.main_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        tail = lines[-limit:]
        return [
            {
                "line": ln,
                "tone": "critical" if " ERROR " in ln else ("warning" if " WARN " in ln else "primary"),
            }
            for ln in tail
        ]

    def capture_snapshot(self, cancel_check: Callable[[], None] | None = None) -> dict[str, Any]:
        if cancel_check is not None:
            cancel_check()
        self.ensure_initialized()
        for existing in self.backups_dir.glob("*"):
            if cancel_check is not None:
                cancel_check()
            if existing.is_file():
                existing.unlink()
        for f in self.logs_dir.glob("*.log.*"):
            if cancel_check is not None:
                cancel_check()
            shutil.copy2(f, self.backups_dir / f.name)
        if cancel_check is not None:
            cancel_check()
        shutil.copy2(self.state_file, self.backups_dir / "state.backup.json")
        return {"backup_files": len(list(self.backups_dir.glob("*")))}

    def execute_action(self, tool_name: str, cancel_check: Callable[[], None] | None = None) -> str:
        if cancel_check is not None:
            cancel_check()
        self.ensure_initialized()
        state = self._read_state()
        if tool_name in ("fs_snapshot_readonly", "k8s_logs_snapshot", "vault_cert_verify", "query_logs", "inspect_host_volume"):
            snap = self.capture_snapshot(cancel_check=cancel_check)
            if cancel_check is not None:
                cancel_check()
            self._append_log("INFO", f"{tool_name} backed up {snap['backup_files']} file(s) to backups/")
            return f"Captured real disk snapshot ({snap['backup_files']} backup file(s))"

        if tool_name == "ansible_acl_patch":
            if cancel_check is not None:
                cancel_check()
            self._append_log("INFO", "ansible_acl_patch verified sandbox log directory permissions")
            return "Verified directory ACL in sandbox_target/logs/"

        if tool_name == "ssh_purge_and_reload":
            if not list(self.backups_dir.glob("*")):
                self.capture_snapshot(cancel_check=cancel_check)
            removed = 0
            freed_bytes = 0
            for f in list(self.logs_dir.glob("*.log.*")):
                if cancel_check is not None:
                    cancel_check()
                freed_bytes += f.stat().st_size
                f.unlink()
                removed += 1
            state["last_fault"] = None
            state["updated_at"] = _utc_now()
            if cancel_check is not None:
                cancel_check()
            self._write_state(state)
            self._append_log("INFO", f"Purged {removed} rotated archive(s) freeing {freed_bytes} bytes")
            return f"Purged {removed} real archive file(s) ({round(freed_bytes / 1024, 1)} KB freed)"

        if tool_name == "k8s_scale":
            state["replica_count"] = max(int(state.get("replica_count", 3)), 6)
            state["cpu_pct"] = 34.5
            state["last_fault"] = None
            state["updated_at"] = _utc_now()
            if cancel_check is not None:
                cancel_check()
            self._write_state(state)
            self._append_log("INFO", f"Scaled sandbox worker replicas to {state['replica_count']}; CPU -> 34.5%")
            return f"Scaled sandbox replicas to {state['replica_count']}"

        if tool_name in ("k8s_rollout_restart", "k8s_rollout_undo", "k8s_pod_drain", "k8s_tls_hot_reload", "coredns_flush", "redis_resync"):
            state["worker_healthy"] = True
            state["error_rate_pct"] = 0.0
            state["cpu_pct"] = 24.0
            state["tls_valid"] = 1
            state["last_fault"] = None
            state["updated_at"] = _utc_now()
            if cancel_check is not None:
                cancel_check()
            self._write_state(state)
            self._append_log("INFO", f"{tool_name} restored worker health; 5xx -> 0.0%")
            return f"Executed {tool_name} on sandbox-target"

        if cancel_check is not None:
            cancel_check()
        self._append_log("INFO", f"Executed {tool_name}")
        return f"Executed {tool_name} cleanly"

    def has_snapshot_drift(self) -> bool:
        """Return True if live sandbox state.json or archive files differ from the backup snapshot."""
        self.ensure_initialized()
        backup_state = self.backups_dir / "state.backup.json"
        if not backup_state.exists():
            return False
        if not self.state_file.exists():
            return True
        if self.state_file.read_bytes() != backup_state.read_bytes():
            return True
        live_archives = {f.name: f.stat().st_size for f in self.logs_dir.glob("*.log.*") if f.is_file()}
        backup_archives = {f.name: f.stat().st_size for f in self.backups_dir.glob("*.log.*") if f.is_file()}
        return live_archives != backup_archives

    def rollback(self) -> dict[str, Any]:
        self.ensure_initialized()
        restored_files = 0
        for b in self.backups_dir.glob("*.log.*"):
            shutil.copy2(b, self.logs_dir / b.name)
            restored_files += 1
        sb = self.backups_dir / "state.backup.json"
        if sb.exists():
            shutil.copy2(sb, self.state_file)
        self._append_log("WARN", f"Rollback restored {restored_files} file(s) and prior state.json")
        return {"restored_files": restored_files}

    def reset(self) -> dict[str, Any]:
        for d in (self.logs_dir, self.backups_dir):
            for f in d.glob("*"):
                if f.is_file():
                    f.unlink()
        if self.state_file.exists():
            self.state_file.unlink()
        self.ensure_initialized()
        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        self.ensure_initialized()
        state = self._read_state()
        archives = list(self.logs_dir.glob("*.log.*"))
        total_bytes = sum(f.stat().st_size for f in self.logs_dir.glob("*") if f.is_file())
        backup_count = len([f for f in self.backups_dir.glob("*") if f.is_file()])
        return {
            **state,
            "sandbox_dir": str(self.root),
            "archive_files": len(archives),
            "logs_size_kb": round(total_bytes / 1024.0, 1),
            "backup_files": backup_count,
            "recent_logs": self.read_logs(limit=6),
        }
