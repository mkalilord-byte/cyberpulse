import os
import sys
from datetime import datetime, timezone
from sqlalchemy import create_engine, text

try:
    engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True, connect_args={"connect_timeout": 5})
    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT heartbeat_at, status, last_error "
                "FROM collector_runtime_status WHERE id = 1"
            )
        ).one_or_none()
    if row is None:
        raise RuntimeError("collector runtime heartbeat has not been initialized")
    heartbeat, status, last_error = row
    if heartbeat.tzinfo is None:
        heartbeat = heartbeat.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - heartbeat).total_seconds()
    if age > 180:
        raise RuntimeError("collector heartbeat is stale: %.0f seconds" % age)
    if status == "failed":
        detail = (last_error or "collector cycle failed")[:300]
        raise RuntimeError("collector runtime reports failed state: " + detail)
    print("collector heartbeat healthy (%.0f seconds old; status=%s)" % (age, status))
except Exception as exc:
    print("collector healthcheck failed: %s" % str(exc)[:500], file=sys.stderr)
    sys.exit(1)
