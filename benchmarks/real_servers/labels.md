# Real-server finding labels

Labels are pending because the first run could not start any MCP server: `sudo` could not prompt from the auditor subprocess, and the audit reported `Could not list tools`. The CLI then printed “No findings” and exited successfully, but those are not valid benchmark reports. The failed output is retained as `*.failed.txt` diagnostics. No findings or explanation judgments have been invented.

The benchmark config omits `--security-opt=no-new-privileges` because Snap Docker rejects it under its AppArmor profile with “operation not permitted.” Add it back when running on Docker Engine installed from Docker's apt repository. All Linux capabilities are still dropped with `--cap-drop=ALL`, so the risk from omitting this option is small.

After running `python benchmarks/real_servers/run.py`, add one row for every reported finding:

| Server and finding | True or false positive | Citation supports explanation | Fix useful | One-line reason |
|---|---|---|---|---|
