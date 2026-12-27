#!/bin/sh

NAME="$1"
shift

while true; do
    echo "HACZE SCUTELIS WATCHDOG: Starting $NAME"
    "$@"
    RC=$?
    echo "HACZE SCUTELIS WATCHDOG: $NAME stopped ($RC)"
    echo "HACZE SCUTELIS WATCHDOG: Restarting in 15 seconds"
    sleep 15
done
