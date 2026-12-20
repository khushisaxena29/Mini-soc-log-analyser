import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLI_FILE = PROJECT_ROOT / "main_v2.py"


def test_cli_processes_valid_log_file(tmp_path):
    database = tmp_path / "test_soc.db"

    result = subprocess.run(
        [
            sys.executable,
            str(CLI_FILE),
            "--input",
            str(PROJECT_ROOT / "sample_logs.txt"),
            "--database",
            str(database)
        ],
        capture_output=True,
        text=True
    )

    assert result.returncode == 0
    assert "Total events processed: 18" in result.stdout
    assert "Brute-force alerts: 4" in result.stdout
    assert "Suspicious successful logins: 1" in result.stdout
    assert "New alerts saved: 5" in result.stdout
    assert database.exists()
def test_cli_prevents_duplicate_alerts(tmp_path):
    database = tmp_path / "duplicate_test.db"

    command = [
        sys.executable,
        str(CLI_FILE),
        "--input",
        str(PROJECT_ROOT / "sample_logs.txt"),
        "--database",
        str(database)
    ]

    first_run = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    second_run = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    assert first_run.returncode == 0
    assert second_run.returncode == 0

    assert "New alerts saved: 5" in first_run.stdout
    assert "New alerts saved: 0" in second_run.stdout
def test_cli_handles_missing_input_file(tmp_path):
    missing_file = tmp_path / "missing_logs.txt"

    result = subprocess.run(
        [
            sys.executable,
            str(CLI_FILE),
            "--input",
            str(missing_file)
        ],
        capture_output=True,
        text=True
    )

    assert result.returncode == 2
    assert "Input log file not found" in result.stderr
def test_cli_reports_malformed_log_lines(tmp_path):
    log_file = tmp_path / "malformed_logs.txt"
    database = tmp_path / "malformed_test.db"

    log_file.write_text("INVALID LOG LINE\n")

    result = subprocess.run(
        [
            sys.executable,
            str(CLI_FILE),
            "--input",
            str(log_file),
            "--database",
            str(database)
        ],
        capture_output=True,
        text=True
    )

    assert result.returncode == 0
    assert "Total events processed: 0" in result.stdout
    assert "Malformed log lines: 1" in result.stdout
    assert "PARSING ERRORS" in result.stdout
    assert "Line 1:" in result.stdout
def test_cli_handles_database_error(tmp_path):
    database = tmp_path  # Existing directory, not a database file

    result = subprocess.run(
        [
            sys.executable,
            str(CLI_FILE),
            "--input",
            str(PROJECT_ROOT / "sample_logs.txt"),
            "--database",
            str(database)
        ],
        capture_output=True,
        text=True
    )

    assert result.returncode == 1
    assert "Error:" in result.stderr
    assert "Traceback" not in result.stderr
