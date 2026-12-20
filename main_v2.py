import argparse
import sqlite3

from pathlib import Path
from detection_engine.pipeline import run_analysis


def main():
    parser = argparse.ArgumentParser(
        description="Mini SOC Log Analyser V2.0"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Path to the security log file"
    )

    parser.add_argument(
        "--database",
        default="data/soc_alerts.db",
        help="Path to the SQLite database"
    )

    args = parser.parse_args()

    log_file = Path(args.input)

    if not log_file.is_file():
        parser.error(f"Input log file not found: {log_file}")

    try:
        result = run_analysis(
            log_file,
            args.database
        )
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")

    print("\n" + "=" * 55)
    print("          MINI SOC LOG ANALYSER V2.0")
    print("=" * 55)

    print(f"\nTotal events processed: {result['total_events']}")
    print(f"Malformed log lines: {result['malformed_lines']}")

    print("\n--- DETECTION SUMMARY ---")

    print(
        f"Brute-force alerts: "
        f"{result['brute_force_alerts']}"
    )

    print(
        f"Suspicious successful logins: "
        f"{result['suspicious_login_alerts']}"
    )

    print(f"New alerts saved: {result['saved_alerts']}")

    print(f"\nDatabase: {args.database}")

    if result["errors"]:
        print("\n--- PARSING ERRORS ---")

        for error in result["errors"]:
            print(error)

    print("\nAnalysis completed.")
    print("=" * 55)


if __name__ == "__main__":
    main()
