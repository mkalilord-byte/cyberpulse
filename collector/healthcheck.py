import os
import sys
from datetime import datetime, timezone
from sqlalchemy import create_engine, text

try:
    engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True, connect_args={"connect_timeout": 5})
    with engine.connect() as connection:
        heartbeat = connection.execute(
            text("SELECT heartbeat_at FROM collector_runtime_status WHERE id = 1")
        ).scalar_one_or_none()
    if heartbeat is None:
        raise RuntimeError("collector runtime heartbeat has not been initialized")
    if heartbeat.tzinfo is None:
        heartbeat = heartbeat.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - heartbeat).total_seconds()
    if age > 180:
        raise RuntimeError("collector heartbeat is stale: %.0f seconds" % age)
    print("collector heartbeat healthy (%.0f seconds old)" % age)
except Exception as exc:
    print("collector healthcheck failed: %s" % str(exc)[:500], file=sys.stderr)
    sys.exit(1)
