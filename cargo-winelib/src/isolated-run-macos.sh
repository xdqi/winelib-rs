#!/bin/bash
set -euo pipefail
app=$1; exe=$2; arch=$3; root=$4
shift 4
app_timeout=${WINELIB_TEST_TIMEOUT:-30}
[[ $app_timeout =~ ^[1-9][0-9]{0,3}$ && $app_timeout -le 3600 ]] || exit 2
case $arch in wow64|win64|dual) ;; *) exit 2 ;; esac

canon_dir() {
    [[ -d $1 ]] && (cd -P -- "$1" 2>/dev/null && pwd -P)
}

first_tool() {
    local name d
    for name in "$@"; do
        for d in "$root/bin" "$root/bin-wow64" "$root/lib/wine"; do
            if [[ -f $d/$name && -x $d/$name ]]; then
                printf '%s\n' "$d/$name"
                return 0
            fi
        done
    done
    return 1
}

loader=${WINELIB_RUNNER_LOADER:-$(first_tool wine64 wine || true)}
server=${WINELIB_RUNNER_SERVER:-$(first_tool wineserver wineserver64 || true)}
if [[ -z $loader || -z $server || ! -f $loader || ! -x $loader || ! -f $server || ! -x $server ]]; then
    echo "Missing Wine loader or wineserver under $root" >&2
    exit 2
fi

real_root=$(canon_dir "$root") || {
    echo "Missing Wine root: $root" >&2
    exit 2
}
root_prefix=${real_root%/}/
app=$(canon_dir "$app") || {
    echo "Missing app directory: $app" >&2
    exit 2
}
[[ -e $app/$exe ]] || {
    echo "Missing application: $app/$exe" >&2
    exit 2
}

have_item() {
    local needle=$1 item
    shift
    for item in "$@"; do
        [[ $item == "$needle" ]] && return 0
    done
    return 1
}

unix= pe32= real_want=
want=${WINELIB_RUNNER_LIBDIR-${WINE_LIBDIR:-}}
lib_candidates=()
if [[ -n $want ]]; then
    real_want=$(canon_dir "$want") || {
        echo "Missing or redirected Wine directory: $want" >&2
        exit 2
    }
    if [[ $real_want != "$root_prefix"* ]]; then
        echo "Missing or redirected Wine directory: $want" >&2
        exit 2
    fi
    lib_candidates+=("$real_want")
fi
for candidate in "$root/lib/wine" "$root/lib64/wine" "$root/lib32/wine"; do
    [[ -d $candidate ]] && lib_candidates+=("$candidate")
done

seen_libs=()
for lib in ${lib_candidates[@]+"${lib_candidates[@]}"}; do
    real_lib=$(canon_dir "$lib") || {
        echo "Missing or redirected Wine directory: $lib" >&2
        exit 2
    }
    if [[ $real_lib != "$root_prefix"* ]]; then
        echo "Missing or redirected Wine directory: $lib" >&2
        exit 2
    fi
    if (( ${#seen_libs[@]} > 0 )) && have_item "$real_lib" "${seen_libs[@]}"; then
        continue
    fi
    seen_libs+=("$real_lib")
    if [[ -z $unix && -f $real_lib/x86_64-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
        unix=$real_lib
    fi
    if [[ -f $real_lib/i386-windows/ntdll.dll && ( -z $pe32 || $real_lib == "$unix" ) ]]; then
        pe32=$real_lib
    fi
done

[[ -n $unix ]] || {
    echo "Missing Wine x86_64-unix runtime under $root" >&2
    exit 2
}
if [[ $arch == wow64 || $arch == dual ]]; then
    [[ -n $pe32 ]] || {
        echo "Missing Wine i386-windows runtime under $root" >&2
        exit 2
    }
fi

tmp_base=${TMPDIR:-/tmp}
tmp_base=${tmp_base%/}
[[ -n $tmp_base ]] || tmp_base=/
work=$(mktemp -d "$tmp_base/winelib-run.XXXXXX")
chmod 700 "$work"
mkdir -m 700 "$work/home" "$work/tmp" "$work/prefix"

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    WINEPREFIX="$work/prefix" "$server" -k >/dev/null 2>&1 || true
    rm -rf -- "$work"
    return "$rc"
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

timeout_seq=0
run_with_timeout() {
    local secs=$1
    shift
    local child_pid watchdog_pid rc timed_out_file
    timeout_seq=$((timeout_seq + 1))
    timed_out_file="$work/timeout.$timeout_seq"
    rm -f -- "$timed_out_file"
    "$@" &
    child_pid=$!
    (
        sleep_pid=
        trap '
            if [[ -n $sleep_pid ]]; then kill "$sleep_pid" 2>/dev/null || true; fi
            set +u
            if [[ -n $! && $! != "$child_pid" ]]; then kill "$!" 2>/dev/null || true; fi
            exit 0
        ' TERM INT
        sleep "$secs" &
        sleep_pid=$!
        wait "$sleep_pid" 2>/dev/null || exit 0
        sleep_pid=
        : > "$timed_out_file"
        kill -TERM "$child_pid" 2>/dev/null || exit 0
        sleep 3 &
        sleep_pid=$!
        wait "$sleep_pid" 2>/dev/null || exit 0
        kill -KILL "$child_pid" 2>/dev/null || true
    ) &
    watchdog_pid=$!
    rc=0
    wait "$child_pid" 2>/dev/null || rc=$?
    kill -TERM "$watchdog_pid" 2>/dev/null || true
    wait "$watchdog_pid" 2>/dev/null || true
    if [[ -e $timed_out_file ]]; then
        rm -f -- "$timed_out_file"
        return 124
    fi
    return "$rc"
}

sb_profile='(version 1)(allow default)(deny network-outbound (remote ip))(deny network-inbound (local ip))'

wine_arch=$arch
if [[ $arch == wow64 || $arch == dual ]]; then
    wine_ver=$(env -i PATH=/usr/bin:/bin /bin/sh -c 'exec "$1" --version' _ "$loader")
    case $wine_ver in
        wine-10.*) wine_arch=win64 ;;
        wine-11.*|wine-12.*) wine_arch=wow64 ;;
        *) echo "Unknown WoW64 callback protocol: $wine_ver" >&2; exit 6 ;;
    esac
fi

clean_env=(
    /usr/bin/env -i
    "PATH=/usr/bin:/bin"
    "HOME=$work/home"
    "USER=${USER:-test}"
    "TMPDIR=$work/tmp"
    "WINEPREFIX=$work/prefix"
    "WINEARCH=$wine_arch"
    "WINEDEBUG=-all"
    "MVK_CONFIG_LOG_LEVEL=1"
    "WINELOADER=$loader"
    "WINESERVER=$server"
    "WINE_LIBDIR=$unix"
    "WINELIB_WINE_ROOT=$root"
    "WINELIB_MEMORY_STATS=${WINELIB_MEMORY_STATS:-0}"
    "WINELIB_TEST_LIST=${WINELIB_TEST_LIST:-}"
    "WINELIB_TEST_EXACT=${WINELIB_TEST_EXACT:-}"
    "WINELIB_TEST_SKIP=${WINELIB_TEST_SKIP:-}"
    "WINELIB_TEST_FILTER=${WINELIB_TEST_FILTER:-}"
    "WINELIB_TEST_MODE=${WINELIB_TEST_MODE:-}"
    "WINELIB_TEST_BACKEND=${WINELIB_TEST_BACKEND:-}"
    "WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe,winedbg.exe=d"
    "LANG=en_US.UTF-8"
)

run_with_timeout 30 "${clean_env[@]}" /usr/bin/sandbox-exec -p "$sb_profile" "$loader" wineboot -u
run_with_timeout 10 "${clean_env[@]}" /bin/sh -c 'exec "$@"' _ "$server" -w

status=0
if [[ $arch == dual || $exe == *.dll ]]; then
    run_with_timeout "$app_timeout" "${clean_env[@]}" "WINEDLLPATH=$app" /usr/bin/sandbox-exec -p "$sb_profile" "$app/$exe" "$@" || status=$?
else
    run_with_timeout "$app_timeout" "${clean_env[@]}" "WINEDLLPATH=$app" /usr/bin/sandbox-exec -p "$sb_profile" "$loader" "$app/$exe" "$@" || status=$?
fi

run_with_timeout 10 "${clean_env[@]}" /bin/sh -c 'exec "$@"' _ "$server" -w
if (( status != 0 )); then
    exit "$status"
fi
echo clean-exit
