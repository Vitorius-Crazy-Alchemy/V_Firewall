"""
Vitorius Firewall - Process Group Micro-Freezer
Atomically freezes execution of an entire process group in kernel space via SIGSTOP,
preventing rogue processes from exfiltrating data or evading containment during operator triage.
"""

import os
import signal
import threading
import logging
from typing import Optional

logger = logging.getLogger('vitorius.lineage.freezer')


class ProcessFreezer:
    """Manages process group suspension (SIGSTOP), resumption (SIGCONT), and termination (SIGKILL)."""

    def __init__(self):
        self._lock = threading.RLock()
        # Maps pgid -> metadata dict
        self._frozen_groups: dict[int, dict] = {}

    def freeze_process_group(self, pid: int, pgid: Optional[int] = None, metadata: Optional[dict] = None) -> bool:
        """
        Atomically freeze the entire process group.
        All child processes, sub-shells, and threads are immediately suspended.
        """
        if pid <= 1 or pid == os.getpid():
            return False
        try:
            target_pgid = pgid or os.getpgid(pid)
        except (ProcessLookupError, OSError):
            target_pgid = pid

        # Never SIGSTOP PID <= 1 or our own process group
        if target_pgid <= 1 or target_pgid == os.getpgid(0):
            try:
                os.kill(pid, signal.SIGSTOP)
                with self._lock:
                    self._frozen_groups[pid] = {
                        'pgid': pid,
                        'root_pid': pid,
                        'pid_only': True,
                        'metadata': metadata or {},
                    }
                logger.info(f"Process [{pid}] frozen individually via SIGSTOP (shared PGID protection).")
                return True
            except Exception as e:
                logger.error(f"Failed freezing PID {pid}: {e}")
                return False

        try:
            os.killpg(target_pgid, signal.SIGSTOP)
            with self._lock:
                self._frozen_groups[target_pgid] = {
                    'pgid': target_pgid,
                    'root_pid': pid,
                    'pid_only': False,
                    'metadata': metadata or {},
                }
            logger.info(f"Process Group [{target_pgid}] (root PID {pid}) frozen in kernel space via SIGSTOP.")
            return True
        except ProcessLookupError:
            logger.debug(f"Process {pid} or group {target_pgid} exited before freeze could apply.")
            return False
        except PermissionError:
            try:
                os.kill(pid, signal.SIGSTOP)
                with self._lock:
                    self._frozen_groups[target_pgid] = {
                        'pgid': target_pgid,
                        'root_pid': pid,
                        'pid_only': True,
                        'metadata': metadata or {},
                    }
                return True
            except Exception as e:
                logger.error(f"Permission denied freezing PID {pid}: {e}")
                return False
        except Exception as e:
            logger.error(f"Error freezing process group {target_pgid}: {e}")
            return False

    def resume_process_group(self, pgid: int) -> bool:
        """Resume execution of a previously frozen process group."""
        with self._lock:
            entry = self._frozen_groups.get(pgid)
        root_pid = entry.get('root_pid', pgid) if entry else pgid
        pid_only = entry.get('pid_only', False) if entry else False
        try:
            if pid_only:
                os.kill(root_pid, signal.SIGCONT)
            else:
                try:
                    os.killpg(pgid, signal.SIGCONT)
                except PermissionError:
                    os.kill(root_pid, signal.SIGCONT)
            with self._lock:
                self._frozen_groups.pop(pgid, None)
            logger.info(f"Process Group [{pgid}] resumed via SIGCONT.")
            return True
        except ProcessLookupError:
            with self._lock:
                self._frozen_groups.pop(pgid, None)
            return True
        except Exception as e:
            logger.error(f"Error resuming process group {pgid}: {e}")
            return False

    def terminate_process_group(self, pgid: int) -> bool:
        """Immediately purge an offending process group and its children from memory."""
        with self._lock:
            entry = self._frozen_groups.get(pgid)
        root_pid = entry.get('root_pid', pgid) if entry else pgid
        pid_only = entry.get('pid_only', False) if entry else False
        try:
            if pid_only:
                os.kill(root_pid, signal.SIGKILL)
            else:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except PermissionError:
                    os.kill(root_pid, signal.SIGKILL)
            with self._lock:
                self._frozen_groups.pop(pgid, None)
            logger.warning(f"Offending Process Group [{pgid}] eradicated via SIGKILL.")
            return True
        except ProcessLookupError:
            with self._lock:
                self._frozen_groups.pop(pgid, None)
            return True
        except Exception as e:
            logger.error(f"Error terminating process group {pgid}: {e}")
            return False

    def is_frozen(self, pgid: int) -> bool:
        with self._lock:
            return pgid in self._frozen_groups

    def get_frozen_groups(self) -> list[dict]:
        """Return list of currently suspended process groups."""
        with self._lock:
            return list(self._frozen_groups.values())
