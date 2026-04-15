from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def _read(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_cloud_init_is_ssh_first():
    text = _read("deploy/terraform/cloud-init.sh")

    assert "git clone" not in text
    assert "firewalld" not in text


def test_setup_installs_requirements_and_service_uses_system_python():
    setup = _read("deploy/setup.sh")
    service = _read("deploy/eu-compliance-scanner.service")

    assert "requirements.txt" in setup
    assert "/usr/bin/python3" in service


def test_root_path_is_browser_friendly():
    server = _read("server.py")

    assert 'if path in {"/", "/index.html"}:' in server
    assert "render_homepage" in server
    assert 'self._html(render_report(_latest_results))' in server
    assert "if args.scan_on_start:" in server
    assert "trigger_scan()" in server


def test_server_exposes_article_and_capability_drilldowns():
    server = _read("server.py")

    assert 'if path == "/api/eu/articles":' in server
    assert 'if path == "/api/eu/capabilities":' in server
    assert 'if path == "/api/eu/reporting":' in server
    assert "Reporting Clock" in server
