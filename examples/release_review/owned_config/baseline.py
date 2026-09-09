"""Owned evaluation fixture: an omitted timeout uses the documented default."""

import json
import sys


value = json.load(sys.stdin)
timeout = value.get("timeout", 30)
if type(timeout) is not int or not 1 <= timeout <= 120:
    print(json.dumps({"error": "timeout must be an integer from 1 to 120"}))
    raise SystemExit(2)
print(json.dumps({"timeout": timeout}))
