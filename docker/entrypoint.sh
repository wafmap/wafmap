#!/bin/sh
# "gui" starts the web UI; anything else goes to the wafmap command.
set -e
if [ "$1" = "gui" ]; then
    shift
    exec wafmap-gui --container "$@"
fi
exec wafmap "$@"
