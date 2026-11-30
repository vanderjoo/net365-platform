#!/bin/sh
# Run each suite in its own process (they share module-level state, so one combined pytest run is not supported).
for t in adengine adcredits adserve adlearn adlocation adrates; do python -m pytest -q -p no:cacheprovider tests/test_$t.py | tail -1; done
