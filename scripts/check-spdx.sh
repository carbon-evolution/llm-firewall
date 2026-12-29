#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Arthur Lin (carbon-evolution)

# Fails and names the files when a tracked source file (.rs, .sh, .py) does not
# start with the licence header.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

missing=0
while IFS= read -r -d '' file; do
  # A script may have its #! line first.
  top=$(head -n 3 -- "$file")
  if [[ $top != *"SPDX-License-Identifier: Apache-2.0"* || $top != *"Copyright (C) "* ]]; then
    echo "no licence header: $file"
    missing=1
  fi
done < <(git ls-files -z -- '*.rs' '*.sh' '*.py')
exit "$missing"
