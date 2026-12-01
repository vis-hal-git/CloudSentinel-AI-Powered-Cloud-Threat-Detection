from datetime import datetime, timedelta, timezone
import random

def make_sample_events(count: int = 80) -> list[dict]:
    """Synthetic events for local testing; not real AWS telemetry."""
    random.seed(7)
    now = datetime.now(timezone.utc)
    names = ["DescribeInstances", "ListBuckets", "GetObject",
             "DescribeSecurityGroups", "ConsoleLogin", "CreateAccessKey"]
    users = ["developer", "analyst", "intern"]
    events = []

    for i in range(count):
        suspicious = i >= count - 8
        event_name = random.choice(["CreateAccessKey", "StopLogging"]) if suspicious else random.choice(names[:4])
        event = {
            "eventTime": (now - timedelta(minutes=random.randint(1, 600))).isoformat(),
            "eventName": event_name,
            "eventSource": "iam.amazonaws.com" if "AccessKey" in event_name else "ec2.amazonaws.com",
            "awsRegion": "ap-south-1",
            "sourceIPAddress": "203.0.113.77" if suspicious else f"10.0.0.{random.randint(2, 30)}",
            "userIdentity": {
                "type": "Root" if suspicious and i % 3 == 0 else "IAMUser",
                "userName": random.choice(users)
            },
            "readOnly": not suspicious,
        }
        if suspicious and i % 2 == 0:
            event["errorCode"] = "AccessDenied"
        events.append(event)
    return events
