import pytest


@pytest.fixture(autouse=True)
def _isolated_plugin_downloads(tmp_path_factory, monkeypatch):
    """Never read or write the real per-user plugin folder, and never print the update hint."""
    monkeypatch.setenv("WAFMAP_DATA_DIR", str(tmp_path_factory.mktemp("wafmap-data")))
    monkeypatch.setenv("WAFMAP_NO_UPDATE_HINT", "1")
    from wafmap import plugins

    monkeypatch.setattr(plugins, "include_downloads", True)


@pytest.fixture(autouse=True)
def _colour_settings_from_the_test_only(monkeypatch):
    """Tests decide about colour themselves: NO_COLOR or FORCE_COLOR in the shell changes nothing."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
