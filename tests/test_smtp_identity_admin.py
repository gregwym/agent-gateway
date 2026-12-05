"""Changing From preserves the actual saved SMTP login and protected overrides."""
import pytest
from passkey_helpers import approval_config


@pytest.mark.parametrize("existing,overridden", [(False, None), (True, None), (True, "login"), (True, "sender")])
def test_smtp_edit_keeps_login_when_only_from_changes(existing, overridden):
    import sys
    from agent_gateway.admin_config import make_connection, mailbox_metadata
    from agent_gateway.config import Config

    raw = approval_config()
    connection = {"id": "mail", "service": "imap-mail", "account": "person_a", "owner": "person_a",
                  "transport": "stdio", "command": [sys.executable, "-m", "agent_gateway.connectors.imap_mail"],
                  "env": {"IMAP_HOST": "imap.mail.me.com", "IMAP_USERNAME": "greg", "SMTP_SENDER": "old@icloud.com"},
                  "secret_env": {"IMAP_PASSWORD": "password"}, "tools": []}
    if overridden == "login":
        connection["secret_env"]["SMTP_USERNAME"] = "protected_login"
    if overridden == "sender":
        connection["env"].pop("SMTP_SENDER")
        connection["secret_env"]["SMTP_SENDER"] = "protected_sender"
    raw["connections"] = [connection] if existing else []
    raw["policy"] = []
    cfg = Config.model_validate(raw)
    edited, fresh = make_connection({"kind": "imap", "id": "mail", "owner": "person_a",
                                "settings": {"username": "greg", "smtp_host": "smtp.mail.me.com", "smtp_sender": "new@icloud.com"},
                                "credentials": {} if existing else {"password": "fake-password"}},
                               cfg, {"password": "fake-password", "protected_login": "kept@icloud.com", "protected_sender": "old@icloud.com"})
    metadata = mailbox_metadata(edited, admin_secrets={})
    if overridden:
        assert "SMTP_USERNAME" not in edited.env
        if overridden == "login":
            assert edited.secret_env["SMTP_USERNAME"] == "protected_login"
        else:
            assert fresh[edited.secret_env["SMTP_USERNAME"]] == "old@icloud.com"
            assert edited.secret_env["SMTP_SENDER"] == "protected_sender"
        assert metadata["smtp_identity_overridden"] and "smtp_username" not in metadata
    else:
        assert edited.env["SMTP_USERNAME"] == ("old@icloud.com" if existing else "greg@icloud.com")
        assert metadata["smtp_username"] == edited.env["SMTP_USERNAME"]
        assert metadata["sender_email"] == "new@icloud.com"
