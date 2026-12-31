#!/bin/bash
set -euo pipefail
app=$1; exe=$2; arch=$3; root=$4
shift 4
case $arch in win32|win64|wow64|dual) ;; *) exit 2 ;; esac
opts=()
# WineHQ 10 ships separate ELF32 wine and ELF64 wine64 loaders. Newer
# installations use bin/wine for both and select the ABI with WINEARCH.
loader=$root/bin/wine
if [[ $arch != win32 && -x $root/bin/wine64 ]]; then
    loader=$root/bin/wine64
fi

# /usr is already mounted. Never expose an entire custom prefix (e.g. $HOME),
# a directory symlink to unrelated data, or an arbitrary host WINE_LIBDIR.
mount_wine_dir() {
    local src=$1 dst=${2:-$1}
    if [[ ! -d $src || $(realpath -e -- "$src") != "$src" ]]; then
        echo "Missing or redirected Wine directory: $src" >&2; exit 2
    fi
    if [[ $src != /usr/* || $src != "$dst" ]]; then opts+=(--ro-bind "$src" "$dst"); fi
}
if [[ $root != /usr && $root != /usr/* ]]; then
    loaders=("$root/bin/wine" "$root/bin/wine64")
    if [[ $arch == wow64 || $arch == dual ]]; then loaders=("$loader"); fi
    for p in "${loaders[@]}" "${loaders[@]/%/-preloader}" "$root"/bin/{wineboot,wineserver,wineserver64}; do
        [[ -e $p ]] || continue
        if [[ ! -f $p || $(realpath -e -- "$p") != "$root/bin/"* ]]; then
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

unix= pe32=
for lib in "$root"/lib{,64,32}/wine "$root"/lib/*-linux-gnu/wine; do
    [[ -d $lib ]] || continue
    if [[ -z $unix && -f $lib/x86_64-unix/ntdll.so && ( ! -v WINE_LIBDIR || $lib -ef $WINE_LIBDIR ) ]]; then
        unix=$lib
    fi
    if [[ -f $lib/i386-windows/ntdll.dll && ( -z $pe32 || $lib == "$unix" ) ]]; then pe32=$lib; fi
    if [[ $arch != wow64 && $arch != dual ]]; then mount_wine_dir "$lib"; fi
done
if [[ $arch != win32 && -n $unix ]]; then opts+=(--setenv WINE_LIBDIR "$unix"); fi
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
    --setenv WINELOADER "$loader" --setenv WINESERVER "$root/bin/wineserver" \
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
    "${WINELOADER%/*}/wineboot" -u; timeout 8s "$WINESERVER" -w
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
