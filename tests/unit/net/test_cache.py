"""Tests for the on-disk response cache."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from fakes import START

from nos_eye.net.cache import ResponseCache


def put(cache: ResponseCache, key: str = "k1", **overrides: object) -> None:
    values: dict[str, object] = {
        "source": "demo",
        "storage": "allowed",
        "status": 200,
        "headers": {"content-type": "application/json"},
        "body": b'{"ok": true}',
        "now": START,
        "ttl": timedelta(hours=1),
    }
    values.update(overrides)
    cache.put(key, **values)  # type: ignore[arg-type]


def test_round_trip(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache.db")
    put(cache)

    entry = cache.get("k1", now=START + timedelta(minutes=59))

    assert entry is not None
    assert entry.status == 200
    assert entry.headers == {"content-type": "application/json"}
    assert entry.body == b'{"ok": true}'


def test_expired_entry_is_a_miss_and_is_removed(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache.db")
    put(cache)

    assert cache.get("k1", now=START + timedelta(hours=1)) is None
    assert cache.count() == 0


def test_reading_does_not_create_the_file(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "cache.db"
    cache = ResponseCache(path)

    assert cache.get("k1", now=START) is None
    assert cache.count() == 0
    assert not path.exists()


def test_transient_storage_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    cache = ResponseCache(path)

    with pytest.raises(ValueError, match="transient"):
        put(cache, storage="transient")
    assert not path.exists()


def test_put_replaces_an_entry(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache.db")
    put(cache)
    put(cache, body=b"new")

    entry = cache.get("k1", now=START)
    assert entry is not None
    assert entry.body == b"new"
    assert cache.count() == 1


def test_purge_expired(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache.db")
    put(cache, "short", ttl=timedelta(minutes=1))
    put(cache, "long", ttl=timedelta(days=1))

    assert cache.purge_expired(now=START + timedelta(hours=1)) == 1
    assert cache.count() == 1


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1)])
def test_ttl_must_be_positive(tmp_path: Path, ttl: timedelta) -> None:
    with pytest.raises(ValueError):
        put(ResponseCache(tmp_path / "cache.db"), ttl=ttl)
