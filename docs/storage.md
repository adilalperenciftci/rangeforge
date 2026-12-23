# Local files

RangeForge stores downloads under the user's data directory and writes runs there too. On Linux the default root is `$XDG_DATA_HOME/rangeforge`, or `~/.local/share/rangeforge` when that variable is unset. On Windows it is `%LOCALAPPDATA%\RangeForge`. On macOS it is `~/Library/Application Support/RangeForge`.

Set `RANGEFORGE_HOME` to use another root. Inside an existing RangeForge source checkout with a `data/` directory, the old `data/`, `runs/`, and `bench/tasks.jsonl` paths still work when the variable is unset. Explicit output paths on commands take precedence.

Run `rf rules pull` to fetch the pinned Sigma checkout, then `rf datasets pull` to fetch and verify the pinned captures. `rf coverage run` and `rf bench build` use the local verified captures. If a capture is absent or fails its hash check, they print the pull command and exit without writing a report.

Copy `lab.example.yaml` to `lab.yaml` and replace its documentation addresses and credential paths before running lab or hardening commands. The example is included in the wheel. Keep the configured `lab.yaml` local; it is ignored by version control.
