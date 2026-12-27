from app import notify


def _ev(**over):
    ev = {"fp": "fp-1", "severity": "high", "source": "falco", "title": "Shell spawned", "entity": "bash(123)"}
    ev.update(over)
    return ev


def test_low_and_medium_events_do_not_notify():
    sent = []
    send = lambda t, b: sent.append((t, b)) or True  # noqa: E731
    assert notify.notify_event(_ev(severity="low"), now=1000.0, send=send) is False
    assert notify.notify_event(_ev(severity="medium"), now=1000.0, send=send) is False
    assert sent == []


def test_high_event_notifies_once_with_rate_limit_and_dedupe():
    sent = []
    send = lambda t, b: sent.append((t, b)) or True  # noqa: E731
    assert notify.notify_event(_ev(), now=1000.0, send=send) is True
    assert len(sent) == 1
    assert "خطير" in sent[0][0] and "Shell spawned" in sent[0][1]
    # Same event (fp) again after cooldown -> deduped
    assert notify.notify_event(_ev(), now=1000.0 + 3600, send=send) is False
    # Different event inside the cooldown window -> throttled
    assert notify.notify_event(_ev(fp="fp-2"), now=1010.0, send=send) is False
    # Different event after cooldown -> notified
    assert notify.notify_event(_ev(fp="fp-2"), now=1100.0, send=send) is True
    assert len(sent) == 2


def test_order_matters_no_duplicate_notification_after_dedupe():
    sent = []
    send = lambda t, b: sent.append((t, b)) or True  # noqa: E731
    notify.notify_event(_ev(), now=2000.0, send=send)
    notify.notify_event(_ev(), now=2000.0 + 60.0, send=send)
    assert len(sent) == 1


def test_failed_or_raising_send_does_not_raise_or_block_retry():
    boom = lambda t, b: (_ for _ in ()).throw(RuntimeError("no dbus"))  # noqa: E731
    assert notify.notify_event(_ev(), now=3000.0, send=boom) is False
    assert notify.notify_event(_ev(), now=3001.0, send=lambda t, b: False) is False

    def ok(t, b):
        return True

    assert notify.notify_event(_ev(), now=3002.0, send=ok) is True


def test_critical_severity_is_notified():
    sent = []
    send = lambda t, b: sent.append((t, b)) or True  # noqa: E731
    assert notify.notify_event(_ev(severity="critical", fp="c1"), now=4000.0, send=send) is True
    assert "حرج" in sent[0][0]


def test_collector_notifies_and_sets_last_event_ts(monkeypatch):
    from app import config, db
    from app.collectors import runs

    sent = []
    monkeypatch.setattr(notify, "desktop_notify", lambda t, b: sent.append((t, b)) or True)
    falco = config.SOURCE_FILES["falco"]
    falco.parent.mkdir(parents=True, exist_ok=True)
    line = (
        '{"time":"2026-12-27T10:00:00.000000000Z","rule":"Shell spawned in a container",'
        '"priority":"Critical","output":"shell spawned","output_fields":{"proc.pid":4242,'
        '"proc.name":"bash","proc.cmdline":"bash -i","proc.pname":"python3"}}'
    )
    falco.write_text(line + "\n", encoding="utf-8")
    runs.run_tails()
    assert len(sent) == 1, sent
    _, items = db.list_events(source="falco")
    assert items and items[0]["severity"] in ("high", "critical")
    status = {s["name"]: s for s in db.get_source_status()}
    assert status["falco"]["last_event_ts"] == items[0]["ts"]
