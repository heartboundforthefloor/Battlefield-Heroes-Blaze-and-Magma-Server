#!/bin/bash
# Stops Blaze and Magma started by start_linux.sh.
cd "$(dirname "$0")"
for s in blaze magma; do
  if [ -e logs/$s.pid ]; then kill "$(cat logs/$s.pid)" 2>/dev/null && echo "stopped $s"; rm -f logs/$s.pid; fi
done
