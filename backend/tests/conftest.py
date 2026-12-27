import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="dp-tests-"))
os.environ["DP_LOG_DIR"] = str(_TMP / "log")
os.environ["DP_STATE_DIR"] = str(_TMP / "state")
os.environ["DP_CONF_DIR"] = str(_TMP / "conf")
os.environ["DP_DB_FILE"] = str(_TMP / "state" / "panel.db")
os.environ["DP_TOKEN_FILE"] = str(_TMP / "conf" / "token")
os.environ["DP_INSIGHTS_FILE"] = str(Path(__file__).resolve().parent.parent / "insights" / "ar.yaml")
os.environ["DP_GUIDES_DIR"] = str(Path(__file__).resolve().parent.parent / "guides")
os.environ["DP_NOTIFY_DISABLE"] = "1"

(_TMP / "log").mkdir(parents=True, exist_ok=True)
(_TMP / "state").mkdir(parents=True, exist_ok=True)
(_TMP / "conf").mkdir(parents=True, exist_ok=True)
(_TMP / "conf" / "token").write_text("test-token-123\n", encoding="utf-8")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config, db  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_db():
    db.init_db()
    with db._lock:
        con = db.connect()
        for table in ("events", "source_status", "posture", "kv"):
            con.execute(f"DELETE FROM {table}")
        con.commit()
        con.close()
    # isolate log files + tailer offsets between tests
    try:
        (config.STATE_DIR / "updates.json").unlink()
    except OSError:
        pass
    for sub in ("falco", "suricata", "opensnitch", "aide"):
        d = config.LOG_DIR / sub
        if d.exists():
            shutil.rmtree(d)
    try:
        from app.collectors import runs
        runs.TAILERS = {name: runs.Tailer(p) for name, p in config.SOURCE_FILES.items()}
    except Exception:  # noqa: BLE001
        pass
    yield


@pytest.fixture
def token_headers():
    return {"Authorization": "Bearer test-token-123"}
