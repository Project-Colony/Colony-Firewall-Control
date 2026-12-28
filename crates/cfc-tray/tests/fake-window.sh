#!/bin/sh
# Stands for the prompt window in the tests of src/asker.rs, which start it
# under the name of what it should do, through a link in a directory of their
# own. Each start adds a line to `starts` there.
here=${0%/*}
echo "$@" >>"$here/starts"
hold() {
    while :; do
        echo "held $1"
        sleep 0.3
    done
}
case ${0##*/} in
holds) hold "1 2" ;;
holds-only-1) hold 1 ;;
silent) exec sleep 60 ;;
closes-its-output)
    exec >&-
    exec sleep 60
    ;;
cannot) exit 3 ;;
crashes) kill -9 $$ ;;
# Shown, until the screen it was on is unplugged.
dies-once)
    [ "$(wc -l <"$here/starts")" -gt 1 ] || {
        echo "held 1"
        sleep 0.3
        exit 1
    }
    hold 1
    ;;
hangs-up)
    echo "held 1"
    exec sleep 60
    ;;
# Its last prompt was over; a new one crossed its exit.
leaves-once)
    [ "$(wc -l <"$here/starts")" -gt 1 ] || exit 0
    hold 1
    ;;
opens)
    echo "a line of a later version"
    echo open a token
    hold 1
    ;;
follows-the-tray) exec cat ;;
esac
