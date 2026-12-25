#!/bin/sh

NAME="$1"
shift

while true; do
    echo "HACZ WATCHDOG: Starting $NAME"
    "$@"
    RC=$?
    echo "HACZ WATCHDOG: $NAME stopped ($RC)"
    echo "HACZ WATCHDOG: Restarting in 15 seconds"
    sleep 15
done
