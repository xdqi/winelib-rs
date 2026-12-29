#!/bin/bash
set -euo pipefail
app=$1; exe=$2; arch=$3; root=$4
case $arch in win32|win64|wow64) ;; *) exit 2 ;; esac
opts=()
# /usr is already mounted. Never expose an entire custom prefix (e.g. $HOME).
if [[ $root != /usr && $root != /usr/* ]]; then
    for p in "$root"/bin/{wine,wine64,wineboot,wineserver,wineserver64,wine-preloader,wine64-preloader} \
             "$root"/lib{,32,64}/wine "$root"/lib/*-linux-gnu/wine "$root"/share/wine; do
        [[ ! -e $p ]] || opts+=(--ro-bind "$p" "$p")
    done
fi
for p in /etc/{passwd,group,localtime,fonts,ld.so.cache,alternatives} /var/cache/fontconfig; do
    [[ ! -e $p ]] || opts+=(--ro-bind "$p" "$p")
done
timeout -k 3s 60s bwrap --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/lib32 /lib32 \
    --symlink usr/sbin /sbin --dev /dev --proc /proc --tmpfs /tmp \
    --dir /home/test --dir /run --tmpfs /test "${opts[@]}" --ro-bind "$app" /app \
    --setenv HOME /home/test --setenv USER test --setenv WINEPREFIX /test/prefix --setenv WINEARCH "$arch" \
    --setenv PATH /usr/bin --setenv WINEDEBUG -all \
    --setenv WINELOADER "$root/bin/wine" --setenv WINESERVER "$root/bin/wineserver" \
    --setenv WINEDLLOVERRIDES 'mscoree,mshtml,winemenubuilder.exe,winedbg.exe=d' \
    --chdir /tmp -- bash -euc '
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
    "${WINELOADER%/*}/wineboot" -u; timeout 8s "$WINESERVER" -w
    status=0
    if [[ $WINEARCH == wow64 ]]; then
        # The bridge uses a private user32 dispatch index, not a stable Windows ABI.
        case $("$WINELOADER" --version) in
            wine-10.*|wine-11.*|wine-12.*) ;;
            *) echo "Unknown WoW64 callback protocol" >&2; exit 6 ;;
        esac
        WINEDLLPATH=/app timeout 15s "$WINELOADER" "/app/$1" || status=$?
    else
        timeout 15s "/app/$1"
    fi
    timeout 8s "$WINESERVER" -w
    if (( status != 0 )); then exit "$status"; fi
    echo clean-exit' -- "$exe"
