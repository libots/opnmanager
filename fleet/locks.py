"""One exclusive write lock per firewall, shared by every workflow that changes a device.

Rule deploys, definition and alias syncs, VIP changes and firmware requests all
take the same lock, so one workflow's preflight ("device unchanged since the
snapshot") cannot be invalidated by another workflow writing at the same time.
The lock is an flock() on a file in the data directory, so it serializes
Gunicorn threads and workers on one host that share OPNMANAGER_DATA_DIR.
"""

import fcntl
import os
from contextlib import contextmanager

from django.conf import settings

from .opnsense_errors import DeviceError


def lock_path(firewall_pk):
    return settings.DATA_DIR / f".device-write-{firewall_pk}.lock"


@contextmanager
def device_write_lock(firewall_pk, operation):
    """Hold the firewall's write lock or raise DeviceError naming the operation already running."""
    with open(lock_path(firewall_pk), "a+", opener=lambda p, flags: os.open(p, flags, 0o600)) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            lock.seek(0)
            holder = lock.read().strip() or "Another device change"
            raise DeviceError(
                f"{holder} is already running for this firewall. Review again after it completes."
            ) from exc
        try:
            lock.seek(0)
            lock.truncate()
            lock.write(operation)
            lock.flush()
            yield
        finally:
            lock.truncate(0)
            fcntl.flock(lock, fcntl.LOCK_UN)


def _maintenance_file():
    return open(settings.DATA_DIR / ".maintenance.lock", "a+", opener=lambda p, flags: os.open(p, flags, 0o600))


@contextmanager
def worker_slot():
    """Shared side of the maintenance lock, held by the job worker while it claims and runs a job.

    Yields False while a restore holds the exclusive side; the worker then leaves the queue alone.
    """
    with _maintenance_file() as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


@contextmanager
def maintenance_lock():
    """Exclusive side: no job is running and the worker claims none until this is released."""
    with _maintenance_file() as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DeviceError(
                "A device job is running or another restore is in progress. Nothing was changed; "
                "try again after it finishes."
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
