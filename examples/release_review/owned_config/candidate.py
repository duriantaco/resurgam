"""Owned evaluation fixture: a deliberate regression removes the default."""

import json
import sys


value = json.load(sys.stdin)
if "timeout" not in value:
    print(json.dumps({"error": "timeout is required"}))
    raise SystemExit(2)
timeout = value["timeout"]
if type(timeout) is not int or not 1 <= timeout <= 120:
    print(json.dumps({"error": "timeout must be an integer from 1 to 120"}))
    raise SystemExit(2)
print(json.dumps({"timeout": timeout}))
