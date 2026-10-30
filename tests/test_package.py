"""Package-level smoke tests."""

import codex_filter


def test_package_is_importable() -> None:
    assert codex_filter.__name__ == "codex_filter"
