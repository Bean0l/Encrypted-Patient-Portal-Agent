"""Stand-in tool for the spike. Carlos's real records Lambda replaces it later.

It only reports which patient ID and record type it received, so we can see
whether the interceptor stamped the right patient ID onto the call.
"""


def handler(event, context):
    # For Gateway Lambda targets, `event` is the tool's arguments.
    return {
        "message": f"got patient ID {event.get('patient_id')}",
        "record_type": event.get("record_type"),
    }
