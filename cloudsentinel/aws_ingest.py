from datetime import datetime, timedelta, timezone
import boto3

def fetch_cloudtrail_events(region: str = "ap-south-1", lookback_hours: int = 24,
                            profile_name: str | None = None) -> list[dict]:
    """
    Read recent management events from CloudTrail Event History.
    AWS credentials are taken from the standard boto3 credential chain.
    """
    session = boto3.Session(profile_name=profile_name, region_name=region)
    client = session.client("cloudtrail")
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=lookback_hours)

    events = []
    paginator = client.get_paginator("lookup_events")
    for page in paginator.paginate(
        StartTime=start,
        EndTime=end,
        PaginationConfig={"MaxItems": 500}
    ):
        for item in page.get("Events", []):
            try:
                import json
                events.append(json.loads(item["CloudTrailEvent"]))
            except (KeyError, TypeError, ValueError):
                continue
    return events
