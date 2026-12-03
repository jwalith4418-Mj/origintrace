"""Offline tests for the source-catalogue CLI command."""

import socket

from origintrace import cli, discover, sources


def test_list_sources_is_offline_and_grouped(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("source catalogue attempted network access or a scan")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(cli.pipeline, "run", forbidden)

    assert cli.main(["--list-sources"]) == 0
    output = capsys.readouterr()
    assert output.err == ""
    assert f"{len(discover.source_catalog())} passive source(s)" in output.out
    assert "Default passive sources" in output.out
    assert "Extended passive sources (--extended)" in output.out
    assert "Baseline-derived sources (headers / HTML)" in output.out
    assert "Optional subdomain hints: --sub NAME or --hints" in output.out

    for source in discover.DEFAULT_SOURCES:
        assert source.name in output.out
    for source in sources.PASSIVE_SOURCES:
        assert source.name in output.out
    assert "key:" in output.out


def test_list_sources_does_not_scan_when_target_is_supplied(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("catalogue command started a scan")

    monkeypatch.setattr(cli.pipeline, "run", forbidden)
    assert cli.main(["example.invalid", "--list-sources"]) == 0
    assert "Default passive sources" in capsys.readouterr().out
