#!/yamato/bin/sh
BB="${YAMATO_BIN:-/yamato/bin}"
LOGDIR="${YAMATO_LOG_DIR:-/yamato/log}"
YTMP="${YAMATO_TMP:-/yamato/tmp}"
R="${YAMATO_ROOT:-}"
INITTAB="${YAMATO_INITTAB:-$R/etc/inittab}"
SHARE="${YAMATO_SHARE:-/yamato/share}"
RESTART_DELAY="${YAMATO_RESTART_DELAY:-3}"
MAX_FAILS="${YAMATO_MAXFAILS:-5}"
PARK="${YAMATO_PARK:-/yamato/yapark}"
PID1=0
[ "$$" = 1 ] && PID1=1
[ "${YAMATO_FAKE_PID1:-}" = 1 ] && PID1=1
LOG="$LOGDIR/boot.log"
SNAP="$YTMP/tree.$$"
WATCHER=""
TAB=$(printf '\t')
cmd_opt() {
    "$BB/tr" ' ' '\n' </proc/cmdline 2>/dev/null | "$BB/sed" -n "s/^$1=//p" | "$BB/head" -n 1
}
BUDGET="${YAMATO_BUDGET:-$(cmd_opt yamato.budget)}"
BUDGET="${BUDGET:-300}"
STEP="${YAMATO_STEP:-$(cmd_opt yamato.step)}"
STEP="${STEP:-30}"
SETTLE="${YAMATO_SETTLE:-$(cmd_opt yamato.settle)}"
SETTLE="${SETTLE:-45}"
say() {
    echo "[yamato] $*" >>"$LOG" 2>/dev/null
    echo "[yamato] $*"
}
children_of() {
    "$BB/awk" -v p="$1" '{ n = split($0, a, ")"); m = split(a[n], f, " "); if (f[2] == p) print $1 }' /proc/[0-9]*/stat 2>/dev/null
}
tree_state() {
    "$BB/awk" -v root="$1" -v skip="$WATCHER" '
        {
            n = split($0, a, ")")
            m = split(a[n], f, " ")
            ppid[$1] = f[2]
            sess[$1] = f[4]
            start[$1] = f[20]
            cpu[$1] = f[12] + f[13]
            name[$1] = $0
            sub(/^[0-9]+ \(/, "", name[$1])
            sub(/\).*/, "", name[$1])
        }
        END {
            depth[root] = 0
            for (pass = 0; pass < 32; pass++)
                for (p in ppid)
                    if (!((p in depth)) && (ppid[p] in depth)) depth[p] = depth[ppid[p]] + 1
            if (skip != "") {
                hide[skip] = 1
                for (pass = 0; pass < 32; pass++)
                    for (p in ppid)
                        if (!((p in hide)) && (ppid[p] in hide)) hide[p] = 1
            }
            total = 0
            for (p in depth) {
                if (p in hide) continue
                print p, ppid[p], depth[p], start[p], sess[p], name[p]
                total += cpu[p]
            }
            print "cpu", total
        }' /proc/[0-9]*/stat 2>/dev/null | "$BB/sort" -o "$SNAP"
}
step_target() {
    tree_state "$1"
    "$BB/awk" -v root="$1" '
        $1 ~ /^[0-9]+$/ {
            ppid[$1] = $2
            start[$1] = $4
            sess[$1] = $5
            name = $6
            for (i = 7; i <= NF; i++) name = name " " $i
            names[$1] = name
        }
        END {
            node = root
            len = 1
            target = ""
            for (hop = 0; hop < 64; hop++) {
                cnt = 0
                delete cand
                for (p in ppid)
                    if (ppid[p] == node) cand[cnt++] = p
                if (cnt == 1) {
                    node = cand[0]
                    len++
                    continue
                }
                if (cnt == 0) {
                    if (len >= 2) target = node
                    break
                }
                best = 0
                bestpid = 0
                for (i = 0; i < cnt; i++) {
                    p = cand[i]
                    if (sess[p] == p) continue
                    # start times are only accurate to 1/100 s: ties go to the higher pid
                    if (start[p] > best || (start[p] == best && p > bestpid)) {
                        best = start[p]
                        bestpid = p
                        target = p
                    }
                }
                break
            }
            if (target != "") print target, names[target]
        }' "$SNAP"
}
kill_tree() {
    children_of "$1" | while read _kt_c; do kill_tree "$_kt_c" "$2"; done
    kill "-$2" "$1" 2>/dev/null
}
kill_steps() {
    step_target "$1" | while read _ks_pid _ks_name; do
        _ks_cmd=$("$BB/tr" '\0' ' ' <"/proc/$_ks_pid/cmdline" 2>/dev/null)
        say "  step idle for ${STEP}s, killed to let boot continue: ${_ks_cmd:-$_ks_name} (pid $_ks_pid)"
        kill_tree "$_ks_pid" TERM
        ( "$BB/sleep" 2; kill_tree "$_ks_pid" KILL ) &
    done
}
watch_loop() {
    _w_t0=$("$BB/date" +%s)
    _w_last=""
    _w_still=0
    while [ "$(($("$BB/date" +%s) - _w_t0))" -lt "$2" ]; do
        "$BB/sleep" 1
        kill -0 "$1" 2>/dev/null || exit 0
        tree_state "$1"
        _w_now=$("$BB/cat" "$SNAP")
        if [ "$_w_now" = "$_w_last" ]; then
            _w_still=$((_w_still + 1))
            if [ "$_w_still" -ge "$STEP" ]; then
                kill_steps "$1"
                _w_still=-3
            fi
        else
            _w_still=0
            _w_last="$_w_now"
        fi
    done
    return 0
}
run_budget() {
    _secs="$1"
    _cmd="$2"
    _detach="${3:-0}"
    [ -n "$_cmd" ] || return 0
    say "run: $_cmd"
    "$BB/sh" -c "$_cmd" &
    _pid=$!
    (
        watch_loop "$_pid" "$_secs"
        step_target "$_pid" | while read _tt_pid _tt_name; do kill_tree "$_tt_pid" TERM; done
        kill -TERM "$_pid" 2>/dev/null
        "$BB/sleep" 2
        kill -KILL "$_pid" 2>/dev/null
    ) &
    _watchdog=$!
    if [ "$_detach" -gt 0 ]; then
        if [ "$PID1" != 1 ]; then echo "$_pid" >"$YTMP/init.pid"; fi
        _t0=$("$BB/date" +%s)
        while [ "$(($("$BB/date" +%s) - _t0))" -lt "$_detach" ]; do
            "$BB/sleep" 1
            kill -0 "$_pid" 2>/dev/null || break
        done
        if kill -0 "$_pid" 2>/dev/null; then
            kill -TERM "$_watchdog" 2>/dev/null
            wait "$_watchdog" 2>/dev/null
            "$BB/rm" -f "$SNAP"
            say "  still running after ${_detach}s, treated as a daemon and left alone"
            return 0
        fi
    fi
    wait "$_pid"
    _rc=$?
    kill -TERM "$_watchdog" 2>/dev/null
    wait "$_watchdog" 2>/dev/null
    "$BB/rm" -f "$SNAP"
    [ "$_detach" -gt 0 ] && [ "$PID1" != 1 ] && "$BB/rm" -f "$YTMP/init.pid"
    case "$_rc" in
        143 | 137)
            say "  timed out (${_secs}s), skipped"
            return 124
            ;;
    esac
    say "  exit $_rc"
    return "$_rc"
}
supervise() {
    _name="$1"
    _cmd="$2"
    _fails=0
    while :; do
        say "respawn [$_name] start: $_cmd"
        _t0=$("$BB/date" +%s)
        "$BB/sh" -c "$_cmd" &
        wait $!
        _rc=$?
        _life=$(($("$BB/date" +%s) - _t0))
        if [ "$_life" -lt 10 ]; then
            _fails=$((_fails + 1))
            if [ "$_fails" -ge "$MAX_FAILS" ]; then
                say "respawn [$_name]: exited within 10s $_fails times in a row, giving up (last exit $_rc)"
                return 1
            fi
        else
            _fails=0
        fi
        say "respawn [$_name]: exited with $_rc after ${_life}s, restarting in $RESTART_DELAY"
        "$BB/sleep" "$RESTART_DELAY"
    done
}
is_console_entry() {
    case "$1" in
        tty* | console* | vc/* | serial/*) return 0 ;;
    esac
    case "$2" in
        *getty* | *login*) return 0 ;;
    esac
    [ "$1" = "-" ] || return 1
    case "$2" in
        "/bin/sh" | "-/bin/sh" | "/bin/sh -l" | "-/bin/sh -l" | "/bin/sh -i" | "/bin/ash" | "/bin/bash") return 0 ;;
    esac
    return 1
}
boot_inittab() {
    _tab="$INITTAB"
    say "running $_tab entries"
    "$BB/awk" -F: '
        /^[[:space:]]*#/ { next }
        NF < 4 { next }
        {
            action = $3; gsub(/[ \t\r]/, "", action)
            id = $1;     gsub(/[ \t\r]/, "", id)
            if (id == "") id = "-"
            proc = $4
            for (i = 5; i <= NF; i++) proc = proc ":" $i
            sub(/\r$/, "", proc)
            sub(/^[ \t]+/, "", proc)
            print action "\t" id "\t" proc
        }' "$_tab" > "$YTMP/inittab.tsv"
    for _phase in sysinit wait; do
        while IFS="$TAB" read -r _a _id _proc; do
            [ "$_a" = "$_phase" ] || continue
            run_budget "$BUDGET" "$_proc"
        done < "$YTMP/inittab.tsv"
    done
    while IFS="$TAB" read -r _a _id _proc; do
        case "$_a" in
            once)
                say "background: $_proc"
                "$BB/sh" -c "$_proc" &
                ;;
            respawn | askfirst)
                if is_console_entry "$_id" "$_proc"; then
                    say "skip console entry ${_id}:$_proc"
                else
                    supervise "$_id" "$_proc" &
                fi
                ;;
        esac
    done < "$YTMP/inittab.tsv"
}
is_elf() {
    [ "$("$BB/od" -An -tx1 -N4 "$1" 2>/dev/null | "$BB/tr" -d ' \n')" = "7f454c46" ]
}
init_kind() {
    is_elf "$1" || return 1
    case "$("$BB/readlink" -f "$1" 2>/dev/null)" in
        */busybox) echo inittab; return 0 ;;
    esac
    if "$BB/grep" -q -a -e "multi-call binary" -e procd "$1" 2>/dev/null; then
        echo inittab
        return 0
    fi
    case "$1" in
        */init | */linuxrc) echo dedicated ;;
        *) return 1 ;;
    esac
}
boot_candidates() {
    say "no inittab, trying init candidates"
    for _c in "$R/sbin/init" "$R/etc/rc.d/rcS" "$R/etc/init.d/rcS" "$R/etc/rc.d/rc.sysinit" \
        "$R/etc/init.d/boot" "$R/bin/init" "$R/etc/preinit" "$R/linuxrc"; do
        [ -e "$_c" ] || continue
        case " ${YAMATO_SKIP:-} " in
            *" $_c ") say "skip $_c: it exited soon after starting last time"; continue ;;
        esac
        _kind=$(init_kind "$_c")
        case "$_kind" in
            inittab)
                say "skip $_c: it is an inittab-driven init, its entries run from here"
                continue
                ;;
            dedicated)
                if [ "$PID1" = 1 ]; then
                    say "running as the firmware's init: $_c (pid 1 of this pid namespace)"
                    echo "$_c" >"$YTMP/boot.candidate"
                    "$BB/sh" "$0" --watch "$$" "$SETTLE" &
                    exec "$_c"
                fi
                say "run $_c: the firmware's init, but not pid 1 here, so its services mostly stay down"
                ;;
        esac
        say "init candidate: $_c"
        _t0=$("$BB/date" +%s)
        if is_elf "$_c"; then
            run_budget "$BUDGET" "$_c" "$SETTLE"
        else
            run_budget "$BUDGET" "$_c"
        fi
        _rc=$?
        _life=$(($("$BB/date" +%s) - _t0))
        case "$_rc" in
            126 | 127) continue ;;
            124) return 0 ;;
        esac
        if [ "$_rc" -ne 0 ] && [ "$_life" -lt 3 ]; then
            say "  $_c exited with $_rc in under 3s, not a boot script, next candidate"
            continue
        fi
        return 0
    done
    say "no usable init candidate"
    return 1
}
overlay_one() {
    if [ -L "$2" ]; then
        "$BB/rm" -f "$2"
    elif [ -d "$2" ] && ! [ -d "$1" ]; then
        "$BB/rm" -rf "$2"
    fi
    if [ -L "$1" ]; then
        "$BB/ln" -sfn "$("$BB/readlink" "$1")" "$2"
    elif [ -d "$1" ]; then
        if [ ! -d "$2" ]; then
            "$BB/mkdir" -p "$2"
            "$BB/chmod" "$("$BB/stat" -c %a "$1")" "$2" 2>/dev/null
        fi
        (
            cd "$1" || exit 1
            for _o_e in * .*; do
                case "$_o_e" in . | ..) continue ;; esac
                [ -e "$_o_e" ] || [ -L "$_o_e" ] || continue
                overlay_one "$1/$_o_e" "$2/$_o_e"
            done
        )
    else
        "$BB/mkdir" -p "${2%/*}"
        "$BB/cp" -a "$1" "$2" >>"$LOG" 2>&1 || say "  cannot overlay $2, see $LOG"
    fi
}
apply_overlay() {
    [ -d "$SHARE/overlay" ] || return 0
    say "applying patch overlay $SHARE/overlay"
    for _t in "$SHARE/overlay"/* "$SHARE/overlay"/.[!.]* "$SHARE/overlay"/..?*; do
        [ -e "$_t" ] || [ -L "$_t" ] || continue
        _name="${_t#"$SHARE/overlay"/}"
        overlay_one "$_t" "$R/$_name"
        "$BB/chown" -hR 0:0 "$R/$_name" 2>/dev/null
    done
}
main() {
    if [ "${1:-}" = "--watch" ]; then
        WATCHER=$$
        watch_loop "$2" "$3"
        exit 0
    fi
    : >"$LOG" 2>/dev/null
    say "boot plan start$([ "$PID1" = 1 ] && echo ' (pid 1 of this pid namespace)')"
    apply_overlay
    if [ -f "$SHARE/pre-boot.sh" ]; then
        run_budget 30 "$BB/sh $SHARE/pre-boot.sh"
    fi
    if [ -f "$INITTAB" ]; then
        boot_inittab
    else
        boot_candidates
    fi
    if [ -f "$SHARE/post-boot.sh" ]; then
        run_budget 30 "$BB/sh $SHARE/post-boot.sh"
    fi
    [ "${YAMATO_NO_DMESG:-}" = 1 ] || "$BB/dmesg" -n 4 2>/dev/null
    say "boot plan done"
    if [ "$PID1" = 1 ]; then
        say "parking as $PARK, services stay up"
        exec "$PARK"
    fi
}
main "$@"
