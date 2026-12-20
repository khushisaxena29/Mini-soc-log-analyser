
def correlate_authentication_failures(events):
    """
    Extract distinct primary PAM authentication failures.

    Related diagnostic messages are ignored.
    Duplicate source event IDs are counted only once.

    Separate authentication failures from the same process
    remain separate events.
    """

    if not isinstance(events, (list, tuple)):
        raise ValueError("Events must be a list or tuple.")

    correlated_events = []
    seen_event_ids = set()

    for event in events:

        if not isinstance(event, dict):
            raise ValueError("Each event must be a dictionary.")

        # Only consider failed authentication events.
        if event.get("event_action") != "authentication-failure":
            continue

        if event.get("event_outcome") != "failure":
            continue

        event_id = event.get("source_event_id")

        if not event_id:
            raise ValueError("Authentication event is missing its event ID.")

        # Prevent duplicate source events.
        if event_id in seen_event_ids:
            continue

        description = str(
            event.get("description", "")
        ).casefold()

        # Keep the primary PAM authentication failure.
        # Ignore secondary diagnostic messages.
        is_primary_failure = (
            "pam_unix(" in description
            and "): authentication failure" in description
        )

        if not is_primary_failure:
            continue

        seen_event_ids.add(event_id)
        correlated_events.append(event)

    return correlated_events
