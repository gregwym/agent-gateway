"""Run the real isolated Amazon wrapper with a disposable upstream and cookie jar."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def test_amazon_wrapper_moves_old_state_and_keeps_rotated_cookies(tmp_path):
    wrapper = tmp_path / "start.py"
    shutil.copyfile(Path(__file__).resolve().parents[1] / "connectors/amazon-orders/start.py", wrapper)
    package = tmp_path / "lib/amazonorders_mcp"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "server.py").write_text(
        "import json, os\nfrom pathlib import Path\n"
        "def main():\n"
        "    jar = Path(os.environ['AMAZON_COOKIE_JAR_PATH'])\n"
        "    print(json.dumps({'path': str(jar), 'cookies': jar.read_text()}))\n"
        "    return 0\n"
    )
    root = tmp_path / "state"
    old = root / "amazon-orders.account.person_a"
    old.mkdir(parents=True)
    imported, rotated = "synthetic imported cookie", "synthetic rotated cookie"
    (old / "cookies.json").write_text(rotated)
    (old / "cookies.sha256").write_text(hashlib.sha256(imported.encode()).hexdigest())
    env = {**os.environ, "AMAZON_COOKIE_JAR_PATH": str(root / "cookies.json"),
           "AGW_SIDECAR_CONNECTION": "amazon-orders.account", "ORDERS_SESSION_SECRET": imported}

    def run(environment):
        return json.loads(subprocess.check_output([sys.executable, "-I", "-S", str(wrapper)], env=environment, text=True))

    first = run(env)
    jar = root / "amazon-orders.account/cookies.json"
    assert first == {"path": str(jar), "cookies": rotated}
    assert not old.exists()
    assert run(env) == first
    assert run({**env, "ORDERS_SESSION_SECRET": "replacement cookie"})["cookies"] == "replacement cookie"
    assert not any(path.name.endswith(".person_a") for path in root.iterdir())
    preview = run({key: value for key, value in env.items() if key != "AGW_SIDECAR_CONNECTION"})
    assert preview["cookies"] == imported and not Path(preview["path"]).exists()
    assert jar.read_text() == "replacement cookie"
