#!/bin/bash
set -euo pipefail
app=$1; exe=$2; arch=$3; root=$4
shift 4
app_timeout=${WINELIB_TEST_TIMEOUT:-15}
[[ $app_timeout =~ ^[1-9][0-9]{0,3}$ && $app_timeout -le 3600 ]] || exit 2
host_arch=$(uname -m)
case $arch in win32|win64|wow64|aarch64|dual) ;; *) exit 2 ;; esac
if [[ $arch == aarch64 && $host_arch != aarch64 ]]; then
    echo "Target arch aarch64 is not supported on $host_arch" >&2; exit 2
fi
if [[ $host_arch == aarch64 && $arch == win32 ]]; then
    echo "Target arch win32 is not supported on aarch64" >&2; exit 2
fi
opts=()
# Runtime tools live in bin/ (WineHQ, Proton, Arch), bin-wow64/ (Proton 10)
# or lib/wine/ (Debian multiarch). WineHQ 10 ships separate wine and wine64;
# newer ones use bin/wine only.
first_tool() {
    local name
    for name in "$@"; do
        local d
        for d in "$root/bin" "$root/bin-wow64" "$root/lib/wine"; do
            if [[ -x $d/$name ]]; then echo "$d/$name"; return 0; fi
        done
    done
    return 1
}
if [[ $arch == win32 ]]; then
    loader=${WINELIB_RUNNER_LOADER:-$(first_tool wine || true)}
else
    loader=${WINELIB_RUNNER_LOADER:-$(first_tool wine64 wine || true)}
fi
server=${WINELIB_RUNNER_SERVER:-$(first_tool wineserver wineserver64 || true)}
if [[ $host_arch == aarch64 && -z $server && -x $root/lib/aarch64-linux-gnu/wine/wineserver ]]; then
    server=$root/lib/aarch64-linux-gnu/wine/wineserver
fi
if [[ -z $server || ( $host_arch != aarch64 && -z $loader ) ]]; then
    echo "Missing Wine loader or wineserver under $root" >&2; exit 2
fi

# /usr is already mounted. Never expose an entire custom prefix (e.g. $HOME),
# a directory symlink to unrelated data, or an arbitrary host WINE_LIBDIR.
real_root=$(realpath -e -- "$root")
root_prefix=${real_root%/}/
have_item() {
    local needle=$1 item
    shift
    for item in "$@"; do
        [[ $item == "$needle" ]] && return 0
    done
    return 1
}
mount_wine_dir() {
    local src=$1 dst=${2:-$1}
    if [[ ! -d $src || $(realpath -e -- "$src") != "$src" ]]; then
        echo "Missing or redirected Wine directory: $src" >&2; exit 2
    fi
    if [[ $src != /usr/* || $src != "$dst" ]]; then opts+=(--ro-bind "$src" "$dst"); fi
}

# The launchers no longer bake a libdir, and bwrap resets PATH, so every
# target needs WINE_LIBDIR. main.rs may pass the discovered runtime files.
unix= pe32= pe64= unix32= real_want=
want=${WINELIB_RUNNER_LIBDIR-${WINE_LIBDIR:-}}
lib_candidates=()
if [[ -n $want ]]; then
    if [[ ! -d $want ]]; then
        echo "Missing or redirected Wine directory: $want" >&2; exit 2
    fi
    real_want=$(realpath -e -- "$want")
    if [[ $real_want != "$root_prefix"* ]]; then
        echo "Missing or redirected Wine directory: $want" >&2; exit 2
    fi
    lib_candidates+=("$real_want")
fi
lib_candidates+=("$root"/lib{,64,32}/wine "$root"/lib/*-linux-gnu/wine)

seen_libs=()
for lib in "${lib_candidates[@]}"; do
    [[ -d $lib ]] || continue
    real_lib=$(realpath -e -- "$lib")
    if [[ $real_lib != "$root_prefix"* ]]; then
        echo "Missing or redirected Wine directory: $lib" >&2; exit 2
    fi
    if have_item "$real_lib" "${seen_libs[@]}"; then continue; fi
    seen_libs+=("$real_lib")
    if [[ $host_arch == aarch64 ]]; then
        if [[ -z $unix && -f $real_lib/aarch64-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
            unix=$real_lib
        fi
        if [[ -f $real_lib/aarch64-windows/ntdll.dll && ( -z $pe64 || $real_lib == "$unix" ) ]]; then pe64=$real_lib; fi
        if [[ -f $real_lib/i386-windows/ntdll.dll && ( -z $pe32 || $real_lib == "$unix" ) ]]; then pe32=$real_lib; fi
    else
        if [[ -z $unix && -f $real_lib/x86_64-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
            unix=$real_lib
        fi
        if [[ -z $unix32 && -f $real_lib/i386-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
            unix32=$real_lib
        fi
        if [[ -f $real_lib/i386-windows/ntdll.dll && ( -z $pe32 || $real_lib == "$unix" ) ]]; then pe32=$real_lib; fi
    fi
    if [[ $arch != wow64 && $arch != dual ]]; then mount_wine_dir "$real_lib"; fi
done
if [[ $host_arch == aarch64 ]]; then
    [[ -n $unix ]] || { echo "Missing Wine aarch64-unix runtime under $root" >&2; exit 2; }
    [[ -n $pe64 ]] || { echo "Missing Wine aarch64-windows runtime under $root" >&2; exit 2; }
    if [[ -z $loader && -x $unix/aarch64-unix/wine ]]; then
        loader=$unix/aarch64-unix/wine
    fi
    [[ -n $loader ]] || { echo "Missing Wine loader or wineserver under $root" >&2; exit 2; }
fi

if [[ $root != /usr && $root != /usr/* ]]; then
    loaders=("$root/bin/wine" "$root/bin/wine64" "$root/bin-wow64/wine" "$root/lib/wine/wine" "$root/lib/wine/wine64" "$loader")
    if [[ $arch == wow64 || $arch == dual ]]; then loaders=("$loader"); fi
    seen_tools=()
    for p in "${loaders[@]}" "${loaders[@]/%/-preloader}" \
             "$root"/bin/{wineserver,wineserver64} "$root"/lib/wine/{wineserver,wineserver64} "$server"; do
        [[ -e $p ]] || continue
        if have_item "$p" "${seen_tools[@]}"; then continue; fi
        seen_tools+=("$p")
        # Wine 12's lib/wine/<arch>-unix/{wine,wine-preloader} are mounted
        # with their directory; everything else must stay under the prefix.
        real_p=$(realpath -e -- "$p")
        if [[ ! -f $p || (
            $real_p != "$root_prefix"bin/* &&
            $real_p != "$root_prefix"bin-wow64/* &&
            $real_p != "$root_prefix"lib/wine/* &&
            $real_p != "$root_prefix"lib64/wine/* &&
            $real_p != "$root_prefix"lib32/wine/* &&
            $real_p != "$root_prefix"lib/*-linux-gnu/wine/* &&
            ( -z $real_want || $real_p != "${real_want%/}/"* )
        ) ]]; then
            echo "Unexpected Wine tool: $p" >&2; exit 2
        fi
        if [[ -L $p ]]; then
            # Preserve Wine 12 bin/wine -> lib/wine/<arch>-unix/wine symlinks so
            # realpath(argv0) still resolves beside ntdll.so inside bwrap.
            opts+=(--symlink "$real_p" "$p")
            if [[ $real_p == "$root_prefix"bin/* || $real_p == "$root_prefix"bin-wow64/* ]]; then
                if ! have_item "$real_p" "${seen_tools[@]}"; then
                    seen_tools+=("$real_p")
                    opts+=(--ro-bind "$real_p" "$real_p")
                fi
            fi
        else
            opts+=(--ro-bind "$p" "$p")
        fi
    done
fi
if [[ -d $root/share/wine ]]; then
    mount_wine_dir "$root/share/wine"
    # Wine 10 __wine_main finds NLS and wine.inf relative to /proc/self/exe
    # (our constrained launcher in /app), not relative to ntdll.so.
    opts+=(--symlink "$root/share/wine" /share/wine)
fi

if [[ $host_arch == aarch64 ]]; then
    opts+=(--setenv WINE_LIBDIR "$unix")
    if [[ $arch == wow64 || $arch == dual ]]; then
        [[ -n $pe32 ]] || { echo 'Missing Wine aarch64-unix or i386-windows runtime' >&2; exit 2; }
        mount_wine_dir "$unix/aarch64-unix"
        mount_wine_dir "$pe64/aarch64-windows" "$unix/aarch64-windows"
        if [[ -d $pe64/x86_64-windows && ( $unix != /usr/* || -d $unix/x86_64-windows ) ]]; then
            mount_wine_dir "$pe64/x86_64-windows" "$unix/x86_64-windows"
        elif [[ -d $unix/x86_64-windows ]]; then
            mount_wine_dir "$unix/x86_64-windows"
        fi
        mount_wine_dir "$pe32/i386-windows" "$unix/i386-windows"
    else
        if [[ $pe64 != "$unix" && ( $unix != /usr/* || -d $unix/aarch64-windows ) ]]; then
            mount_wine_dir "$pe64/aarch64-windows" "$unix/aarch64-windows"
        fi
        if [[ -n $pe32 && $pe32 != "$unix" && ( $unix != /usr/* || -d $unix/i386-windows ) ]]; then
            mount_wine_dir "$pe32/i386-windows" "$unix/i386-windows"
        fi
    fi
else
    if [[ $arch == win32 ]]; then
        # Native i386 loads i386-unix/ntdll.so from its own libdir.
        [[ -n $unix32 ]] || { echo "Missing Wine i386-unix runtime under $root" >&2; exit 2; }
        opts+=(--setenv WINE_LIBDIR "$unix32")
    else
        [[ -n $unix ]] || { echo "Missing Wine x86_64-unix runtime under $root" >&2; exit 2; }
        opts+=(--setenv WINE_LIBDIR "$unix")
    fi
    if [[ $arch == wow64 || $arch == dual ]]; then
        [[ -n $unix && -n $pe32 ]] || { echo 'Missing Wine x86_64-unix or i386-windows runtime' >&2; exit 2; }
        # Wine 10 needs PE32 modules beside its ELF64 runtime, even when the
        # distribution provides them under lib/wine rather than lib64/wine.
        mount_wine_dir "$unix/x86_64-unix"
        mount_wine_dir "$unix/x86_64-windows"
        mount_wine_dir "$pe32/i386-windows" "$unix/i386-windows"
        # Do not depend on a multilib host or fall back to running ELF32 Wine.
        for p in /usr/lib/i386-linux-gnu /usr/lib32 /usr/lib{,64}/wine/i386-unix; do
            [[ ! -d $p ]] || opts+=(--tmpfs "$p")
        done
    fi
fi
for p in /etc/{passwd,group,localtime,fonts,ld.so.cache,alternatives} /var/cache/fontconfig; do
    [[ ! -e $p ]] || opts+=(--ro-bind "$p" "$p")
done
wine_arch=$arch
case $arch in
    dual) wine_arch=wow64 ;;
    aarch64) wine_arch=win64 ;;
esac
fex_ec=0 fex_wow=0
if [[ $host_arch == aarch64 ]]; then
    if [[ -f $pe64/aarch64-windows/libarm64ecfex.dll || -f $unix/aarch64-windows/libarm64ecfex.dll ]]; then
        fex_ec=1
    fi
    if [[ -f $pe64/aarch64-windows/libwow64fex.dll || -f $unix/aarch64-windows/libwow64fex.dll ]]; then
        fex_wow=1
    fi
fi
lib32_opts=()
if [[ $host_arch != aarch64 || -e /usr/lib32 ]]; then
    lib32_opts=(--symlink usr/lib32 /lib32)
fi
if [[ $host_arch == aarch64 && -d /sys/devices/system/cpu ]]; then
    # Wine's init_logical_proc_info and FEX (libarm64ecfex/libwow64fex) read
    # CPU topology/features from /sys/devices/system/cpu. Bind only that
    # read-only subtree so /sys/class/net stays absent inside the sandbox.
    opts+=(--ro-bind /sys/devices/system/cpu /sys/devices/system/cpu)
fi
command -v bwrap >/dev/null || { echo "Missing bubblewrap (bwrap) required for isolated runner" >&2; exit 2; }
timeout -k 3s "$((app_timeout + 45))s" bwrap --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 "${lib32_opts[@]}" \
    --symlink usr/sbin /sbin --dev /dev --proc /proc --tmpfs /tmp \
    --dir /home/test --dir /run --tmpfs /test "${opts[@]}" --ro-bind "$app" /app \
    --setenv HOME /home/test --setenv USER test --setenv WINEPREFIX /test/prefix --setenv WINEARCH "$wine_arch" \
    --setenv PATH /usr/bin --setenv WINEDEBUG -all \
    --setenv WINELOADER "$loader" --setenv WINESERVER "$server" \
    --setenv WINELIB_WINE_ROOT "$root" \
    --setenv WINELIB_MEMORY_STATS "${WINELIB_MEMORY_STATS:-0}" \
    --setenv WINELIB_TEST_LIST "${WINELIB_TEST_LIST:-}" --setenv WINELIB_TEST_EXACT "${WINELIB_TEST_EXACT:-}" \
    --setenv WINELIB_TEST_SKIP "${WINELIB_TEST_SKIP:-}" --setenv WINELIB_APP_TIMEOUT "$app_timeout" \
    --setenv WINELIB_TEST_FILTER "${WINELIB_TEST_FILTER:-}" --setenv WINELIB_TEST_MODE "${WINELIB_TEST_MODE:-}" \
    --setenv WINELIB_TEST_BACKEND "${WINELIB_TEST_BACKEND:-}" \
    --setenv WINEDLLOVERRIDES 'mscoree,mshtml,winemenubuilder.exe,winedbg.exe=d' \
    --chdir /tmp -- bash -euc '
    exe=$1; arch=$2; host_arch=$3; fex_ec=$4; fex_wow=$5; shift 5
    test "$(ls /sys/class/net/ 2>/dev/null || :)" = "" || exit 3
    test "$(ip -o link | wc -l)" -eq 1
    ip -o link show lo
    test -z "$(ip -4 route show)" && test -z "$(ip -6 route show default)" || exit 4
    if ip -4 route get 192.0.2.1 >/dev/null 2>&1 || ip -6 route get 2001:db8::1 >/dev/null 2>&1; then exit 5; fi
    echo "no IPv4/IPv6 egress; DISPLAY and WAYLAND_DISPLAY unset"
    mkdir -m 700 /run/user
    export XDG_RUNTIME_DIR=/run/user
    export LANG=C.UTF-8
    locale charmap | grep -Fxq UTF-8
    if [[ $arch == wow64 || $arch == dual || $host_arch == aarch64 ]]; then
        # The bridge uses a private user32 dispatch index, not a stable Windows ABI.
        # Wine 10 only accepts win32 or win64, even for new WoW64.
        case $("$WINELOADER" --version) in
            wine-10.*) export WINEARCH=win64 ;;
            wine-11.*|wine-12.*) ;;
            *) echo "Unknown bridge callback protocol" >&2; exit 6 ;;
        esac
    fi
    if [[ $host_arch == aarch64 && ( $fex_ec -eq 1 || $fex_wow -eq 1 ) ]]; then
        # Pre-seed FEX WoW64 emulators before wineboot -u; FLG_ADDREG_NOCLOBBER
        # preserves them in a single pass when #arch=win64 is present.
        mkdir -p "$WINEPREFIX"
        {
            printf "%s\n" "WINE REGISTRY Version 2" ";; All keys relative to REGISTRY\\\\Machine" "" "#arch=win64"
            if (( fex_ec )); then
                printf "%s\n" "" "[Software\\\\Microsoft\\\\Wow64\\\\amd64]" "@=\"libarm64ecfex.dll\""
            fi
            if (( fex_wow )); then
                printf "%s\n" "" "[Software\\\\Microsoft\\\\Wow64\\\\x86]" "@=\"libwow64fex.dll\""
            fi
        } > "$WINEPREFIX/system.reg"
    fi
    "$WINELOADER" wineboot -u; timeout 8s "$WINESERVER" -w
    status=0
    if [[ $arch == dual ]]; then
        timeout "${WINELIB_APP_TIMEOUT}s" "/app/$exe" "$@" || status=$?
    elif [[ $arch == wow64 || ( $host_arch == aarch64 && ( $arch == win64 || $arch == aarch64 ) ) ]]; then
        if [[ $exe == *.dll ]]; then
            timeout "${WINELIB_APP_TIMEOUT}s" "/app/$exe" "$@" || status=$?
        elif [[ $exe == launch ]]; then
            WINEDLLPATH=/app timeout "${WINELIB_APP_TIMEOUT}s" /app/launch "$@" || status=$?
        else
            WINEDLLPATH=/app timeout "${WINELIB_APP_TIMEOUT}s" "$WINELOADER" "/app/$exe" "$@" || status=$?
        fi
    else
        timeout "${WINELIB_APP_TIMEOUT}s" "/app/$exe" "$@" || status=$?
    fi
    timeout 8s "$WINESERVER" -w
    if (( status != 0 )); then exit "$status"; fi
    echo clean-exit' -- "$exe" "$arch" "$host_arch" "$fex_ec" "$fex_wow" "$@"
