from datetime import datetime


def parse_logs(file_path):
    """
    Read and validate login events from a log file.

    Returns:
        events: List of valid login event dictionaries.
        errors: List of malformed log record descriptions.
    """

    events = []
    errors = []

    with open(file_path, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                parts = line.split()

                if len(parts) < 5:
                    raise ValueError("Missing log fields")

                timestamp = datetime.strptime(
                    parts[0] + " " + parts[1],
                    "%Y-%m-%d %H:%M:%S"
                )

                fields = {}

                for part in parts[2:]:

                    if "=" not in part:
                        raise ValueError("Invalid field format")

                    key, value = part.split("=", 1)
                    fields[key] = value

                user = fields.get("USER")
                ip = fields.get("IP")
                status = fields.get("STATUS")

                if not user or not ip:
                    raise ValueError("Missing username or IP")

                if status not in ("SUCCESS", "FAILED"):
                    raise ValueError("Invalid login status")

                events.append({
                    "timestamp": timestamp,
                    "user": user,
                    "ip": ip,
                    "status": status
                })

            except (ValueError, IndexError) as error:

                errors.append(
                    f"Line {line_number}: {error}"
                )

    return events, errors
