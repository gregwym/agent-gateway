"""Move references owned by the host while the gateway and its writers are stopped."""

from __future__ import annotations

from contextlib import ExitStack
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from . import admin_rename
from .admin import AdminController
from .admin_config import ManagedStore, kind_of
from .approval import DenyAllApprover
from .audit import Audit
from .config import Config, ConfigError, load_config
from .connectors._mail_events import STATE, WEB_STATE
from .lock import Lock
from .passkey import Refused
from .runtime import Runtime
from .server import Gateway, connector_state_dir


def host_config(cfg, section, old, new):
    raw = cfg.model_dump()
    if section == "connections":
        for row in raw["connections"]:
            if row["id"] == new:
                raise Refused("duplicate_connector", 409)
            if row["id"] == old:
                row["id"] = new
        for row in raw["policy"] + raw["mail_events"]:
            if row["connection"] == old:
                row["connection"] = new
    else:
        if new in raw["principals"]:
            raise Refused("duplicate_identity", 409)
        for row in raw[section]:
            if row["id"] == old:
                row["id"] = new
                row.pop("name", None)
        admin_rename.identity_references(raw, old, new)
        if raw["admin"]["owner"] == old:
            raw["admin"]["owner"] = new
    return Config.model_validate(raw)


def write_queue(path, content):
    with NamedTemporaryFile(dir=path.parent, prefix=".rename-mail-", delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def rename_queue(directory, old, new, rollback):
    for filename, field in ((STATE, "outbox"), (WEB_STATE, "queues")):
        path = directory / filename
        if not path.exists():
            continue
        content = path.read_bytes()
        state = json.loads(content)
        groups = [state.get(field, [])] if field == "outbox" else state.get(field, {}).values()
        changed = False
        for queue in groups:
            for event in queue:
                if event["data"].get("mailbox") == old:
                    event["data"]["mailbox"] = new
                    changed = True
        if changed:
            rollback.callback(write_queue, path, content)
            write_queue(path, json.dumps(state).encode("utf-8"))


async def rename(cfg_path, cfg, secrets, args):
    section = {"member": "members", "group": "households", "connection": "connections"}[args.kind]
    old, new = args.old, args.new
    lock = Lock.load(cfg.lock_file)
    dry_store = ManagedStore(Gateway(cfg, lock, secrets, Audit(None), DenyAllApprover()))
    state = dry_store.candidate()
    current, _, _ = dry_store.effective(state)
    if section == "connections":
        if not admin_rename.connection(dry_store, state, old, new):
            return {"id": new}
        conn = current.connection(old)
        if kind_of(conn) == "gateway_config":
            raise Refused("invalid_configuration_connector", 400)
        old_mail = connector_state_dir(current, old)
        moves = [(old_mail, connector_state_dir(current, new))]
    else:
        if not admin_rename.identity(state["config"], section, old, new):
            return {"id": new}
        if section == "members" and old == current.admin.owner:
            state["admin_owner"] = new
        old_mail = None
        sidecars = [c for c in current.connections if c.socket and c.owner == old]
        if sidecars and (not args.sidecar_dir or not Path(args.sidecar_dir).is_dir()):
            raise ConfigError("provide the affected sidecar state directory with --sidecar-dir")
        root = Path(args.sidecar_dir) if sidecars else None
        moves = [(root / f"{c.service}.{c.account}.{old}", root / f"{c.service}.{c.account}.{new}") for c in sidecars]
    if any(new_dir.exists() or new_dir.is_symlink() or old_dir.is_symlink() for old_dir, new_dir in moves):
        raise ConfigError("a state directory already exists at the new name or is a symlink")

    expected = host_config(cfg, section, old, new)
    changed = sorted(key for key, value in cfg.model_dump().items() if expected.model_dump()[key] != value)
    supplied = Path(args.updated_config) if args.updated_config else None
    if supplied and (supplied.resolve() == cfg_path.resolve() or supplied.is_symlink()
                     or load_config(supplied) != expected):
        raise ConfigError("updated YAML must contain only the required rename references")
    dry_store.base = expected
    dry_store.reconcile(state)
    report = {"id": new, "host_fields": changed,
              "state_directories": sum(source.exists() for source, _ in moves)}
    if not args.write:
        return report
    if changed and not supplied:
        raise ConfigError("prepare the listed YAML changes and pass --updated-config before writing")

    controller = AdminController(Runtime(Gateway(cfg, lock, secrets, Audit(cfg.audit.path, cfg.audit.retention_days))))
    controller.store.base = expected
    revision = controller.store.state["revision"]
    with ExitStack() as rollback:
        try:
            for source, destination in moves:
                if not source.exists():
                    continue
                source.rename(destination)
                rollback.callback(destination.rename, source)
                if source == old_mail:
                    rename_queue(destination, old, new, rollback)
            await controller._commit(state, "host_rename", renaming=(section, old, new))
        finally:
            if controller.store.state["revision"] != revision:
                rollback.pop_all()
    if changed:
        try:
            os.replace(supplied, cfg_path)
        except OSError as exc:
            raise ConfigError("could not publish the updated YAML; restore the saved host config and state before restarting") from exc
    return report
