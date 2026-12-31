#!/bin/bash
set -euo pipefail
app=$1; exe=$2; arch=$3; root=$4
shift 4
case $arch in win32|win64|wow64|dual) ;; *) exit 2 ;; esac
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
if [[ -z $loader || -z $server ]]; then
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
unix= pe32= unix32= real_want=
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
    if [[ -z $unix && -f $real_lib/x86_64-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
        unix=$real_lib
    fi
    if [[ -z $unix32 && -f $real_lib/i386-unix/ntdll.so && ( -z $real_want || $real_lib == "$real_want" ) ]]; then
        unix32=$real_lib
    fi
    if [[ -f $real_lib/i386-windows/ntdll.dll && ( -z $pe32 || $real_lib == "$unix" ) ]]; then pe32=$real_lib; fi
    if [[ $arch != wow64 && $arch != dual ]]; then mount_wine_dir "$real_lib"; fi
done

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
        opts+=(--ro-bind "$p" "$p")
    done
fi
if [[ -d $root/share/wine ]]; then
    mount_wine_dir "$root/share/wine"
    # Wine 10 __wine_main finds NLS and wine.inf relative to /proc/self/exe
    # (our constrained launcher in /app), not relative to ntdll.so.
    opts+=(--symlink "$root/share/wine" /share/wine)
fi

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
for p in /etc/{passwd,group,localtime,fonts,ld.so.cache,alternatives} /var/cache/fontconfig; do
    [[ ! -e $p ]] || opts+=(--ro-bind "$p" "$p")
done
wine_arch=$arch
if [[ $arch == dual ]]; then wine_arch=wow64; fi
timeout -k 3s 60s bwrap --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/lib32 /lib32 \
    --symlink usr/sbin /sbin --dev /dev --proc /proc --tmpfs /tmp \
    --dir /home/test --dir /run --tmpfs /test "${opts[@]}" --ro-bind "$app" /app \
    --setenv HOME /home/test --setenv USER test --setenv WINEPREFIX /test/prefix --setenv WINEARCH "$wine_arch" \
    --setenv PATH /usr/bin --setenv WINEDEBUG -all \
    --setenv WINELOADER "$loader" --setenv WINESERVER "$server" \
    --setenv WINELIB_WINE_ROOT "$root" \
    --setenv WINEDLLOVERRIDES 'mscoree,mshtml,winemenubuilder.exe,winedbg.exe=d' \
    --chdir /tmp -- bash -euc '
    exe=$1; arch=$2; shift 2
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
    if [[ $arch == wow64 || $arch == dual ]]; then
        # The bridge uses a private user32 dispatch index, not a stable Windows ABI.
        # Wine 10 only accepts win32 or win64, even for new WoW64.
        case $("$WINELOADER" --version) in
            wine-10.*) export WINEARCH=win64 ;;
            wine-11.*|wine-12.*) ;;
            *) echo "Unknown WoW64 callback protocol" >&2; exit 6 ;;
        esac
    fi
    "$WINELOADER" wineboot -u; timeout 8s "$WINESERVER" -w
    status=0
    if [[ $arch == dual ]]; then
        timeout 15s "/app/$exe" "$@" || status=$?
    elif [[ $arch == wow64 ]]; then
        if [[ $exe == *.dll ]]; then
            timeout 15s "/app/$exe" "$@" || status=$?
        elif [[ $exe == launch ]]; then
            WINEDLLPATH=/app timeout 15s /app/launch "$@" || status=$?
        else
            WINEDLLPATH=/app timeout 15s "$WINELOADER" "/app/$exe" "$@" || status=$?
        fi
    else
        timeout 15s "/app/$exe" "$@" || status=$?
    fi
    timeout 8s "$WINESERVER" -w
    if (( status != 0 )); then exit "$status"; fi
    echo clean-exit' -- "$exe" "$arch" "$@"
