"""Rename existing identifiers and their live references in the managed state."""

from __future__ import annotations

import copy
import re

from .admin_config import CONNECTOR_NAME, kind_of
from .config import NAME, ConnectionCfg
from .passkey import Refused


def identity(raw, section, old, new):
    if not isinstance(new, str) or not re.fullmatch(NAME, new):
        raise Refused("invalid_member_name", 400)
    row = next((row for row in raw[section] if row["id"] == old), None)
    if row is None:
        raise Refused("not_found", 404)
    if old == new:
        return False
    if new in raw["principals"]:
        raise Refused("duplicate_identity", 409)
    row["id"] = new
    row.pop("name", None)
    identity_references(raw, old, new)
    return True


def identity_references(raw, old, new):
    raw["principals"] = [new if principal == old else principal for principal in raw["principals"]]
    raw["shared"] = [new if principal == old else principal for principal in raw["shared"]]
    for row in raw["members"]:
        if row["household"] == old:
            row["household"] = new
    for row in raw["clients"]:
        for field in ("principal", "household"):
            if row.get(field) == old:
                row[field] = new
    for row in raw["connections"]:
        for field in ("owner", "approver"):
            if row.get(field) == old:
                row[field] = new
        if row["env"].get("DEMO_ACCOUNT") == old and kind_of(ConnectionCfg.model_validate(row)) == "demo":
            row["env"]["DEMO_ACCOUNT"] = new
    for rule in raw["policy"]:
        if old in rule["principals"]:
            rule["principals"] = [new if principal == old else principal for principal in rule["principals"]]


def connection(store, state, old, new):
    raw = state["config"]
    row = next((row for row in raw["connections"] if row["id"] == old), None)
    if row is None:
        raise Refused("not_found", 404)
    if old == new:
        return False
    if not isinstance(new, str) or not re.fullmatch(CONNECTOR_NAME, new):
        raise Refused("invalid_connector_name", 400)
    if any(row["id"] == new for row in raw["connections"]):
        raise Refused("duplicate_connector", 409)
    _, lock, _ = store.effective(state)
    row["id"] = new
    for rule in raw["policy"]:
        if rule["connection"] == old:
            rule["connection"] = new
    state["locks"][new] = copy.deepcopy(lock.entries.get(old, {}))
    state["locks"].pop(old, None)
    for key in ("website_catalogs", "bundled_catalog"):
        entries = state.get(key, {})
        if old in entries:
            entries[new] = entries.pop(old)
    for target in state.get("mail_webhooks", {}).values():
        if old in target["bindings"]:
            target["bindings"][new] = target["bindings"].pop(old)
    if old in state.get("web_mail_takeovers", ()):
        state["web_mail_takeovers"] = [new if name == old else name for name in state["web_mail_takeovers"]]
    return True


def recover_passkey_rename(store, approver):
    state = store.state
    if not (pending := state.get("pending_passkey_rename")):
        return
    # The state still names the old member. A successfully published rename
    # removes the record in the same atomic file write as the configuration.
    with approver._db() as db:
        db.executemany("UPDATE credentials SET principal=? WHERE id=? AND principal=?",
                       [(pending["old"], bytes.fromhex(key), pending["new"]) for key in pending["keys"]])
    state = copy.deepcopy(state)
    del state["pending_passkey_rename"]
    store.save(state)


def save_member_rename(store, approver, state, old, new, *, administrator=False):
    recover_passkey_rename(store, approver)
    with approver._db(write=False) as db:
        if approver._credentials(db, [new]):
            raise Refused("duplicate_identity", 409)
        keys = [bytes(row["id"]).hex() for row in approver._credentials(db, [old])]
    if keys:
        handles = state.setdefault("passkey_user_handles", {})
        for key in keys:
            handles.setdefault(key, old)
        staged = copy.deepcopy(store.state)
        staged["pending_passkey_rename"] = {"old": old, "new": new, "keys": keys}
        store.save(staged)
    try:
        with approver._db() as db:
            db.executemany("UPDATE credentials SET principal=? WHERE id=? AND principal=?",
                           [(new, bytes.fromhex(key), old) for key in keys])
            db.execute("DELETE FROM enrollments WHERE principal=?", (old,))
            db.execute("DELETE FROM ceremonies WHERE action='enroll' AND binding=?", (old,))
            if administrator:
                for table in ("admin_sessions", "admin_confirmations", "admin_ceremonies", "admin_bootstrap"):
                    db.execute(f"DELETE FROM {table}")
        state.pop("pending_passkey_rename", None)
        store.save(state)
    except Exception:
        recover_passkey_rename(store, approver)
        raise
