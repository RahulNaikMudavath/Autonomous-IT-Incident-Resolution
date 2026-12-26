from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3
import threading
import time
from typing import Any, Iterator

from backend.app.config import settings
from backend.app.db.database import db_session, get_connection
from backend.app.services.host_telemetry import SandboxTargetManager
from backend.app.services.policy import TOOL_POLICY_CATALOG


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class _ExecutionGuard:
    """Cooperative cancellation, deadline, and atomic commit gate for a single tool call."""

    def __init__(self, tool_name: str, service: str, timeout: float) -> None:
        self.tool_name = tool_name
        self.service = service
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.cancel_event = threading.Event()
        self._lock = threading.Lock()
        self._state = "running"

    def _timeout_message(self) -> str:
        return f"Tool '{self.tool_name}' timed out after {self.timeout:.2f}s on {self.service}"

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set() or self._state == "cancelled" or time.monotonic() >= self.deadline

    def check(self) -> None:
        if self.is_cancelled():
            raise TimeoutError(self._timeout_message())

    def wait(self, seconds: float) -> None:
        self.check()
        self.cancel_event.wait(min(max(0.0, seconds), self.remaining()))
        self.check()

    def cancel(self) -> bool:
        self.cancel_event.set()
        with self._lock:
            if self._state == "running":
                self._state = "cancelled"
                return True
            return self._state == "cancelled"

    def attach_sqlite_guard(self, conn: sqlite3.Connection) -> None:
        conn.set_progress_handler(lambda: 1 if self.is_cancelled() else 0, 200)

    @contextmanager
    def commit_scope(self) -> Iterator[None]:
        self.check()
        with self._lock:
            if self._state != "running" or self.is_cancelled():
                raise TimeoutError(self._timeout_message())
            yield
            self._state = "committed"


class MonitoringTool:
    """Enterprise monitoring connector querying telemetry, logs, alerts, and SLO probes in SQLite."""

    def get_metrics(self, service: str) -> dict[str, Any]:
        with db_session() as conn:
            row = conn.execute("SELECT * FROM service_telemetry WHERE service = ?", (service,)).fetchone()
            if not row:
                now = _utc_now()
                conn.execute(
                    """
                    INSERT INTO service_telemetry (
                        service, cpu_pct, disk_pct, error_rate_pct, latency_ms,
                        tls_valid, replica_count, active_alerts_json, recent_logs_json, updated_at
                    ) VALUES (?, 38.0, 62.0, 0.2, 22, 1, 3, '[]', '[]', ?)
                    """,
                    (service, now),
                )
                row = conn.execute("SELECT * FROM service_telemetry WHERE service = ?", (service,)).fetchone()
        d = dict(row)
        d["active_alerts"] = json.loads(d.pop("active_alerts_json") or "[]")
        d["recent_logs"] = json.loads(d.pop("recent_logs_json") or "[]")
        d["snapshot"] = json.loads(d.pop("snapshot_json") or "null")
        return d

    def record_alert_signal(
        self,
        service: str,
        raw_alerts: list[str],
        raw_logs: list[dict[str, str]],
        scenario_hint: str = "custom",
    ) -> dict[str, Any]:
        """Inject incoming monitoring signals into service_telemetry so probes evaluate live state."""
        metrics = self.get_metrics(service)
        hint = (scenario_hint + " " + " ".join(raw_alerts)).lower()
        cpu, disk, err, lat, tls = (
            float(metrics["cpu_pct"]),
            float(metrics["disk_pct"]),
            float(metrics["error_rate_pct"]),
            int(metrics["latency_ms"]),
            int(metrics["tls_valid"]),
        )
        if "disk" in hint or "/var/log" in hint or "storage" in hint:
            disk = max(disk, 94.2)
            lat = max(lat, 42)
        if "cpu" in hint or "load" in hint or "thread" in hint:
            cpu = max(cpu, 96.0)
        if "crash" in hint or "502" in hint or "503" in hint or "5xx" in hint or "error_rate" in hint or "error rate" in hint or "panic" in hint or "deploy" in hint:
            err = max(err, 14.2)
            lat = max(lat, 480)
        if "tls" in hint or "ssl" in hint or "cert" in hint:
            tls = 0
            err = max(err, 11.5)
        if "mem" in hint or "heap" in hint or "oom" in hint:
            cpu = max(cpu, 88.5)
            lat = max(lat, 310)

        with db_session() as conn:
            conn.execute(
                """
                UPDATE service_telemetry
                SET cpu_pct = ?, disk_pct = ?, error_rate_pct = ?, latency_ms = ?, tls_valid = ?,
                    active_alerts_json = ?, recent_logs_json = ?, updated_at = ?
                WHERE service = ?
                """,
                (
                    cpu,
                    disk,
                    err,
                    lat,
                    tls,
                    json.dumps(raw_alerts),
                    json.dumps(raw_logs),
                    _utc_now(),
                    service,
                ),
            )
        return self.get_metrics(service)

    def query_alerts(self, service: str) -> list[str]:
        return self.get_metrics(service)["active_alerts"]

    def query_logs(self, service: str) -> list[dict[str, str]]:
        return self.get_metrics(service)["recent_logs"]

    def health_probe(self, service: str, force_fail: bool = False) -> dict[str, Any]:
        """Validate whether service telemetry meets SLO thresholds after remediation."""
        if force_fail:
            return {
                "healthy": False,
                "reason": f"SLO check failed on {service}: error_rate_pct exceeded 2.0% recovery threshold",
                "metrics": self.get_metrics(service),
            }
        m = self.get_metrics(service)
        issues: list[str] = []
        if m["disk_pct"] >= 85.0:
            issues.append(f"disk_pct={m['disk_pct']}%")
        if m["cpu_pct"] >= 85.0:
            issues.append(f"cpu_pct={m['cpu_pct']}%")
        if m["error_rate_pct"] >= 2.0:
            issues.append(f"error_rate={m['error_rate_pct']}%")
        if int(m["tls_valid"]) == 0:
            issues.append("tls_cert=invalid")
        if issues:
            return {
                "healthy": False,
                "reason": f"SLO breach remains on {service}: {', '.join(issues)}",
                "metrics": m,
            }
        return {
            "healthy": True,
            "reason": f"SLO recovery confirmed on {service} (cpu={m['cpu_pct']}%, disk={m['disk_pct']}%, err={m['error_rate_pct']}%)",
            "metrics": m,
        }


class TicketingTool:
    """Enterprise ticketing integration querying historical incidents & paging on-call SREs."""

    def find_related_tickets(self, service: str, keywords: str = "") -> list[dict[str, str]]:
        like_svc = f"%{service}%"
        like_kw = f"%{keywords.split()[0]}%" if keywords.strip() else like_svc
        with db_session() as conn:
            rows = conn.execute(
                """
                SELECT id, title, status FROM incidents
                WHERE service LIKE ? OR title LIKE ?
                ORDER BY opened_at DESC LIMIT 3
                """,
                (like_svc, like_kw),
            ).fetchall()
        if not rows:
            return [{"id": "INC-1904", "title": f"Historical precedent for {service}", "status": "Resolved"}]
        return [{"id": r["id"], "title": r["title"], "status": r["status"]} for r in rows]

    def page_oncall(self, incident_id: str, reason: str) -> dict[str, str]:
        return {
            "channel": "sre-primary",
            "incident_id": incident_id,
            "status": "paged",
            "reason": reason,
        }


class AutomationTool:
    """Safe policy-gated automation script executor with pre-change snapshots, timeouts, and rollback."""

    def __init__(self, monitoring: MonitoringTool) -> None:
        self.monitoring = monitoring
        self.sandbox = SandboxTargetManager()

    def _validate_mode(self, execution_mode: str) -> str:
        mode = (execution_mode or settings.execution_mode or "DEMO").strip().upper()
        if mode not in ("DEMO", "SANDBOX", "LIVE"):
            raise ValueError(f"Invalid execution_mode '{execution_mode}'")
        return mode

    def capture_snapshot(self, service: str, execution_mode: str = "DEMO") -> dict[str, Any]:
        mode = self._validate_mode(execution_mode)
        if mode == "SANDBOX" and service == "sandbox-target":
            self.sandbox.capture_snapshot()
        m = self.monitoring.get_metrics(service)
        snap = {
            "cpu_pct": m["cpu_pct"],
            "disk_pct": m["disk_pct"],
            "error_rate_pct": m["error_rate_pct"],
            "latency_ms": m["latency_ms"],
            "tls_valid": m["tls_valid"],
            "replica_count": m["replica_count"],
            "captured_at": _utc_now(),
        }
        with db_session() as conn:
            conn.execute(
                "UPDATE service_telemetry SET snapshot_json = ?, updated_at = ? WHERE service = ?",
                (json.dumps(snap), _utc_now(), service),
            )
        return snap

    def has_verified_rollback(self, service: str, step: dict[str, Any], execution_mode: str = "DEMO") -> bool:
        mode = self._validate_mode(execution_mode)
        if mode == "LIVE":
            return False
        tool_name = str(step.get("tool_name") or "")
        meta = TOOL_POLICY_CATALOG.get(tool_name)
        if not meta or not meta.get("rollback_supported", False):
            return False
        spec = str(step.get("rollback_spec") or "").strip().lower()
        if not spec or any(
            token in spec for token in ("none", "n/a", "no rollback", "unverified", "manual only", "irreversible")
        ):
            return False
        m = self.monitoring.get_metrics(service)
        if not m.get("snapshot"):
            return False
        if mode == "SANDBOX" and service == "sandbox-target":
            return (self.sandbox.backups_dir / "state.backup.json").exists()
        return True

    def has_state_drift(self, service: str, execution_mode: str = "DEMO") -> bool:
        """Return True if live telemetry or sandbox files differ from the pre-change snapshot."""
        mode = self._validate_mode(execution_mode)
        if mode == "SANDBOX" and service == "sandbox-target" and self.sandbox.has_snapshot_drift():
            return True
        m = self.monitoring.get_metrics(service)
        snap = m.get("snapshot")
        if not snap:
            return False
        return any(
            m.get(field) != snap.get(field)
            for field in ("cpu_pct", "disk_pct", "error_rate_pct", "latency_ms", "tls_valid", "replica_count")
        )

    def _default_metrics_row(self, service: str) -> dict[str, Any]:
        return {
            "service": service,
            "cpu_pct": 38.0,
            "disk_pct": 62.0,
            "error_rate_pct": 0.2,
            "latency_ms": 22,
            "tls_valid": 1,
            "replica_count": 3,
            "active_alerts": [],
            "recent_logs": [],
            "snapshot": None,
            "updated_at": _utc_now(),
        }

    def _read_metrics_for_tool(self, service: str, guard: _ExecutionGuard) -> tuple[dict[str, Any], bool]:
        """Read telemetry without lazy-inserting before the commit gate; preserves monkeypatches."""
        if getattr(self.monitoring.get_metrics, "__func__", None) is not MonitoringTool.get_metrics:
            guard.check()
            metrics = self.monitoring.get_metrics(service)
            guard.check()
            return metrics, True

        guard.check()
        conn: sqlite3.Connection | None = None
        try:
            conn = get_connection(timeout=guard.remaining())
            guard.attach_sqlite_guard(conn)
            row = conn.execute("SELECT * FROM service_telemetry WHERE service = ?", (service,)).fetchone()
        except sqlite3.OperationalError as exc:
            if guard.is_cancelled():
                raise TimeoutError(guard._timeout_message()) from exc
            raise
        finally:
            if conn is not None:
                conn.set_progress_handler(None, 0)
                conn.close()

        guard.check()
        if not row:
            return self._default_metrics_row(service), False
        d = dict(row)
        d["active_alerts"] = json.loads(d.pop("active_alerts_json") or "[]")
        d["recent_logs"] = json.loads(d.pop("recent_logs_json") or "[]")
        d["snapshot"] = json.loads(d.pop("snapshot_json") or "null")
        return d, True

    def _run_tool_impl(
        self,
        tool_name: str,
        service: str,
        mode: str,
        simulate_error: str | None = None,
        _guard: _ExecutionGuard | None = None,
    ) -> dict[str, Any]:
        if simulate_error == "timeout":
            if _guard is not None:
                _guard.wait(0.05)
            else:
                time.sleep(0.05)
        elif simulate_error:
            raise RuntimeError(f"Execution failed for {tool_name} on {service}: {simulate_error}")

        meta = TOOL_POLICY_CATALOG.get(tool_name)
        if meta is None:
            raise ValueError(f"Tool '{tool_name}' is not in policy catalog")

        if mode == "LIVE" and not meta.get("read_only", False):
            raise PermissionError(
                f"LIVE infrastructure execution is disabled for '{tool_name}' on {service}; escalating to human SRE"
            )

        if _guard is not None:
            m, exists_in_db = self._read_metrics_for_tool(service, _guard)
        else:
            m = self.monitoring.get_metrics(service)
            exists_in_db = True

        new_snapshot: dict[str, Any] | None = None
        if not m.get("snapshot"):
            if _guard is not None:
                _guard.check()
                if mode == "SANDBOX" and service == "sandbox-target":
                    self.sandbox.capture_snapshot(cancel_check=_guard.check)
                new_snapshot = {
                    "cpu_pct": m["cpu_pct"],
                    "disk_pct": m["disk_pct"],
                    "error_rate_pct": m["error_rate_pct"],
                    "latency_ms": m["latency_ms"],
                    "tls_valid": m["tls_valid"],
                    "replica_count": m["replica_count"],
                    "captured_at": _utc_now(),
                }
            else:
                self.capture_snapshot(service, execution_mode=mode)

        cpu, disk, err, lat, tls, replicas = (
            float(m["cpu_pct"]),
            float(m["disk_pct"]),
            float(m["error_rate_pct"]),
            int(m["latency_ms"]),
            int(m["tls_valid"]),
            int(m["replica_count"]),
        )
        summary = f"Executed {tool_name} on {service}"

        if tool_name in ("fs_snapshot_readonly", "k8s_logs_snapshot", "vault_cert_verify", "query_logs", "inspect_host_volume"):
            summary = f"Read-only snapshot captured cleanly for {service}"
        elif tool_name == "ansible_acl_patch":
            disk = max(55.0, round(disk - 4.0, 1))
            summary = f"Patched directory ownership on {service}; awaiting log purge"
        elif tool_name == "ssh_purge_and_reload":
            disk = 61.0
            lat = 8
            summary = f"Purged rotated log archives on {service}; disk usage -> 61.0%"
        elif tool_name == "k8s_rollout_restart":
            err = 0.1
            lat = 22
            cpu = min(cpu, 44.0)
            summary = f"Rolling restart completed on {service}; error rate -> 0.1%"
        elif tool_name == "k8s_rollout_undo":
            err = 0.1
            lat = 19
            cpu = min(cpu, 38.0)
            summary = f"Rolled back canary deployment on {service}; error rate -> 0.1%"
        elif tool_name == "k8s_scale":
            replicas = max(replicas, 6)
            cpu = 41.2
            lat = 18
            summary = f"Scaled {service} replicas to {replicas}; CPU -> 41.2%"
        elif tool_name == "k8s_pod_drain":
            cpu = 36.0
            err = 0.1
            lat = 20
            summary = f"Captured heap dump and drained pod on {service}; heap/CPU stabilized"
        elif tool_name == "k8s_tls_hot_reload":
            tls = 1
            err = 0.0
            summary = f"Hot-reloaded TLS leaf cert on {service}; handshake failures -> 0.0%"
        elif tool_name in ("coredns_flush", "redis_resync"):
            err = 0.0
            lat = 12
            summary = f"Completed {tool_name} on {service}; latency -> 12ms"

        if _guard is None:
            if mode == "SANDBOX" and service == "sandbox-target":
                summary = self.sandbox.execute_action(tool_name)
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE service_telemetry
                    SET cpu_pct = ?, disk_pct = ?, error_rate_pct = ?, latency_ms = ?,
                        tls_valid = ?, replica_count = ?, updated_at = ?
                    WHERE service = ?
                    """,
                    (cpu, disk, err, lat, tls, replicas, _utc_now(), service),
                )
            return {
                "tool": tool_name,
                "service": service,
                "execution_mode": mode,
                "output": summary,
                "metrics": self.monitoring.get_metrics(service),
            }

        _guard.check()
        if mode == "SANDBOX" and service == "sandbox-target":
            summary = self.sandbox.execute_action(tool_name, cancel_check=_guard.check)
            _guard.check()

        now = _utc_now()
        conn: sqlite3.Connection | None = None
        row: sqlite3.Row | None = None
        try:
            conn = get_connection(timeout=_guard.remaining())
            _guard.attach_sqlite_guard(conn)
            if not exists_in_db:
                conn.execute(
                    """
                    INSERT INTO service_telemetry (
                        service, cpu_pct, disk_pct, error_rate_pct, latency_ms,
                        tls_valid, replica_count, active_alerts_json, recent_logs_json, snapshot_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', '[]', ?, ?)
                    """,
                    (
                        service,
                        cpu,
                        disk,
                        err,
                        lat,
                        tls,
                        replicas,
                        json.dumps(new_snapshot) if new_snapshot is not None else "null",
                        now,
                    ),
                )
            elif new_snapshot is not None:
                conn.execute(
                    """
                    UPDATE service_telemetry
                    SET cpu_pct = ?, disk_pct = ?, error_rate_pct = ?, latency_ms = ?,
                        tls_valid = ?, replica_count = ?, snapshot_json = ?, updated_at = ?
                    WHERE service = ?
                    """,
                    (cpu, disk, err, lat, tls, replicas, json.dumps(new_snapshot), now, service),
                )
            else:
                conn.execute(
                    """
                    UPDATE service_telemetry
                    SET cpu_pct = ?, disk_pct = ?, error_rate_pct = ?, latency_ms = ?,
                        tls_valid = ?, replica_count = ?, updated_at = ?
                    WHERE service = ?
                    """,
                    (cpu, disk, err, lat, tls, replicas, now, service),
                )
            row = conn.execute("SELECT * FROM service_telemetry WHERE service = ?", (service,)).fetchone()
            with _guard.commit_scope():
                conn.commit()
        except TimeoutError:
            if conn is not None:
                conn.set_progress_handler(None, 0)
                conn.rollback()
            raise
        except sqlite3.OperationalError as exc:
            if conn is not None:
                conn.set_progress_handler(None, 0)
                conn.rollback()
            if _guard.is_cancelled():
                raise TimeoutError(_guard._timeout_message()) from exc
            raise
        except Exception:
            if conn is not None:
                conn.set_progress_handler(None, 0)
                conn.rollback()
            raise
        finally:
            if conn is not None:
                conn.set_progress_handler(None, 0)
                conn.close()

        metrics_after = dict(row) if row else {**m, "cpu_pct": cpu, "disk_pct": disk, "error_rate_pct": err, "latency_ms": lat, "tls_valid": tls, "replica_count": replicas, "updated_at": now}
        if "active_alerts_json" in metrics_after:
            metrics_after["active_alerts"] = json.loads(metrics_after.pop("active_alerts_json") or "[]")
        if "recent_logs_json" in metrics_after:
            metrics_after["recent_logs"] = json.loads(metrics_after.pop("recent_logs_json") or "[]")
        if "snapshot_json" in metrics_after:
            metrics_after["snapshot"] = json.loads(metrics_after.pop("snapshot_json") or "null")
        return {
            "tool": tool_name,
            "service": service,
            "execution_mode": mode,
            "output": summary,
            "metrics": metrics_after,
        }

    def execute_tool(
        self,
        tool_name: str,
        service: str,
        execution_mode: str = "DEMO",
        timeout_seconds: float | None = None,
        simulate_error: str | None = None,
    ) -> dict[str, Any]:
        """Execute an approved automation tool with timeout protection and execution mode isolation."""
        mode = self._validate_mode(execution_mode)
        timeout = float(timeout_seconds if timeout_seconds is not None else settings.execution_timeout_seconds)
        if timeout <= 0:
            raise TimeoutError(f"Execution timed out for '{tool_name}' on {service} (timeout={timeout}s)")

        guard = _ExecutionGuard(tool_name=tool_name, service=service, timeout=timeout)
        pool = ThreadPoolExecutor(max_workers=1)
        future = pool.submit(self._run_tool_impl, tool_name, service, mode, simulate_error, guard)
        try:
            remaining = guard.remaining()
            if remaining <= 0:
                raise FutureTimeoutError()
            return future.result(timeout=remaining)
        except FutureTimeoutError as exc:
            if not guard.cancel():
                return future.result()
            raise TimeoutError(
                f"Tool '{tool_name}' timed out after {timeout:.2f}s on {service}"
            ) from exc
        finally:
            if future.done():
                pool.shutdown(wait=True)
            else:
                pool.shutdown(wait=False, cancel_futures=True)

    def rollback_service(self, service: str, execution_mode: str = "DEMO") -> dict[str, Any]:
        """Restore pre-change snapshot metrics when validation/execution fails or operator initiates rollback."""
        mode = self._validate_mode(execution_mode)
        if mode == "LIVE":
            raise PermissionError(
                f"LIVE rollback execution is disabled on {service}; escalating to human SRE"
            )
        if mode == "SANDBOX" and service == "sandbox-target":
            self.sandbox.rollback()
        m = self.monitoring.get_metrics(service)
        snap = m.get("snapshot")
        if snap:
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE service_telemetry
                    SET cpu_pct = ?, disk_pct = ?, error_rate_pct = ?, latency_ms = ?,
                        tls_valid = ?, replica_count = ?, updated_at = ?
                    WHERE service = ?
                    """,
                    (
                        snap["cpu_pct"],
                        snap["disk_pct"],
                        snap["error_rate_pct"],
                        snap["latency_ms"],
                        snap["tls_valid"],
                        snap["replica_count"],
                        _utc_now(),
                        service,
                    ),
                )
        return {
            "service": service,
            "execution_mode": mode,
            "restored": bool(snap),
            "metrics": self.monitoring.get_metrics(service),
        }
