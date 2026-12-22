# shellcheck shell=bash
# Enforced confinement for every phase that runs external programs.
#
# rz_sandbox <ro|rw> <net|nonet> <run-dir|-> -- command [args...]
#
# Inside the namespace the project root is the only host directory that is
# visible apart from tool/library/certificate locations, and those are mounted
# read-only. HOME, siblings and parent projects are absent, not merely
# unwritable. `ro` mounts the project read-only too (used by --check).
# Callers must have set PROJECT_ROOT (physical path).

RZ_SANDBOX_TOOLS=(bash env git python3 node cc gcc g++ pkg-config curl patch flock
  sha256sum gzip tar xz sed awk grep find diff cmp file readelf bwrap make shellcheck jq cat)

rz_sandbox_available() {
  command -v bwrap >/dev/null 2>&1 &&
    bwrap --unshare-all --ro-bind / / --proc /proc --dev /dev -- "$(command -v true)" >/dev/null 2>&1
}

# Directories (physical) that hold the required tools, in first-seen order.
rz_tool_path() {
  local tool where dir out=""
  for tool in "${RZ_SANDBOX_TOOLS[@]}"; do
    where=$(command -v -- "$tool" 2>/dev/null) || continue
    [[ $where == /* ]] || continue
    dir=$(cd -P -- "$(dirname -- "$where")" && pwd -P) || continue
    case "$dir/" in
      /nix/store/* | /usr/* | /bin/* | /sbin/* | /opt/*) ;;
      *) # wrappers in private directories are skipped in favour of the real tool
        where=$(readlink -f -- "$where")
        dir=$(dirname -- "$where")
        case "$dir/" in /nix/store/* | /usr/* | /bin/* | /sbin/* | /opt/*) ;; *) continue ;; esac
        ;;
    esac
    [[ ":$out:" == *":$dir:"* ]] || out+="${out:+:}$dir"
  done
  printf '%s' "$out"
}

rz_sandbox() {
  local mode=$1 net=$2 run=$3
  shift 3
  [[ $1 == -- ]] && shift
  local -a a=(--unshare-all --die-with-parent --new-session --clearenv
    --hostname rzwasi-sandbox --proc /proc --dev /dev)
  [[ $net == net ]] && a+=(--share-net)

  # Tool and library locations (read-only).
  local d real
  if [[ -d /nix/store ]]; then a+=(--ro-bind /nix/store /nix/store); fi
  for d in /usr /bin /sbin /lib /lib32 /lib64 /opt; do
    [[ -e $d ]] || continue
    if [[ -L $d ]]; then
      a+=(--symlink "$(readlink "$d")" "$d")
    elif [[ -d /nix/store ]]; then
      # NixOS: only a handful of symlinks into the store live here.
      while IFS= read -r real; do
        a+=(--symlink "$(readlink -f -- "$real")" "$real")
      done < <(find "$d" -maxdepth 2 -type l 2>/dev/null)
    else
      a+=(--ro-bind "$d" "$d")
    fi
  done
  [[ -L /run/current-system ]] && a+=(--symlink "$(readlink -f /run/current-system)" /run/current-system)

  # Name resolution and certificates.
  if [[ $net == net ]]; then
    for d in /etc/resolv.conf /etc/hosts /etc/nsswitch.conf; do
      real=$(readlink -f -- "$d" 2>/dev/null) && [[ -f $real ]] && a+=(--ro-bind "$real" "$d")
    done
  fi
  local ca=""
  for d in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [[ -e $d ]] && ca=$(readlink -f -- "$d") && break
  done
  [[ -n $ca ]] && a+=(--ro-bind "$ca" /etc/ssl/certs/ca-certificates.crt)
  [[ -d /etc/fonts ]] && a+=(--ro-bind "$(readlink -f /etc/fonts)" /etc/fonts)

  # Project mount.
  local bind=--bind home tmp
  [[ $mode == ro ]] && bind=--ro-bind
  a+=("$bind" "$PROJECT_ROOT" "$PROJECT_ROOT")
  # emcc starts Python with -E and would write bytecode into the pinned SDK.
  if [[ -d $PROJECT_ROOT/.emsdk && -z ${RZ_SANDBOX_SDK_WRITABLE:-} ]]; then
    a+=(--ro-bind "$PROJECT_ROOT/.emsdk" "$PROJECT_ROOT/.emsdk")
  fi
  if [[ $run == - ]]; then
    a+=(--size 268435456 --tmpfs /tmp)
    home=/tmp/home tmp=/tmp
  else
    a+=(--bind "$run/tmp" /tmp)
    home=$run/home tmp=$run/tmp
  fi

  local sdk=$PROJECT_ROOT/.emsdk
  a+=(
    --setenv PATH "$PROJECT_ROOT/scripts/bin:$sdk/emscripten/emscripten:$(rz_tool_path):$sdk/emscripten/bin"
    --setenv HOME "$home" --setenv TMPDIR "$tmp" --setenv TMP "$tmp" --setenv TEMP "$tmp"
    --setenv XDG_CACHE_HOME "$home/.cache" --setenv XDG_CONFIG_HOME "$home/.config"
    --setenv XDG_DATA_HOME "$home/.local/share" --setenv XDG_STATE_HOME "$home/.local/state"
    --setenv XDG_RUNTIME_DIR "$home/.run"
    --setenv LANG C.UTF-8 --setenv LC_ALL C.UTF-8 --setenv TZ UTC
    --setenv USER builder --setenv LOGNAME builder --setenv SHELL /bin/sh
    --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTHONNOUSERSITE 1 --setenv PYTHONHASHSEED 0
    --setenv GIT_CONFIG_NOSYSTEM 1 --setenv GIT_CONFIG_GLOBAL /dev/null
    --setenv GIT_TERMINAL_PROMPT 0 --setenv GIT_OPTIONAL_LOCKS 0
    --setenv GIT_ASKPASS /bin/false --setenv GIT_NO_REPLACE_OBJECTS 1
    --setenv GIT_CONFIG_COUNT 5
    --setenv GIT_CONFIG_KEY_0 core.hooksPath --setenv GIT_CONFIG_VALUE_0 /dev/null
    --setenv GIT_CONFIG_KEY_1 core.fsmonitor --setenv GIT_CONFIG_VALUE_1 false
    --setenv GIT_CONFIG_KEY_2 advice.detachedHead --setenv GIT_CONFIG_VALUE_2 false
    --setenv GIT_CONFIG_KEY_3 gc.auto --setenv GIT_CONFIG_VALUE_3 0
    --setenv GIT_CONFIG_KEY_4 maintenance.auto --setenv GIT_CONFIG_VALUE_4 false
    --setenv NODE_DISABLE_COMPILE_CACHE 1 --setenv NO_UPDATE_NOTIFIER 1 --setenv NO_COLOR 1
    --setenv EM_CONFIG "$PROJECT_ROOT/scripts/emscripten-config.py"
    --setenv RZWASI_ROOT "$PROJECT_ROOT"
    --setenv RZWASI_SANDBOX "$mode:$net"
  )
  [[ -n $ca ]] && a+=(--setenv SSL_CERT_FILE /etc/ssl/certs/ca-certificates.crt
    --setenv GIT_SSL_CAINFO /etc/ssl/certs/ca-certificates.crt
    --setenv CURL_CA_BUNDLE /etc/ssl/certs/ca-certificates.crt)
  # NixOS runs foreign ELF tools (the SDK, ninja) through nix-ld.
  if [[ -n ${NIX_LD:-} && -n ${NIX_LD_LIBRARY_PATH:-} ]]; then
    a+=(--setenv NIX_LD "$(readlink -f "$NIX_LD")"
      --setenv NIX_LD_LIBRARY_PATH "$(readlink -f "$NIX_LD_LIBRARY_PATH")")
  fi
  local v
  for v in ${RZ_SANDBOX_PASS:-}; do [[ -v $v ]] && a+=(--setenv "$v" "${!v}"); done

  a+=(--dir /build --ro-bind-data 11 /etc/passwd --ro-bind-data 12 /etc/group --remount-ro /
    --chdir "$PROJECT_ROOT")
  bwrap "${a[@]}" -- "$@" </dev/null \
    11< <(printf 'builder:x:%s:%s:builder:%s:/bin/sh\n' "$(id -u)" "$(id -g)" "$home") \
    12< <(printf 'builder:x:%s:\n' "$(id -g)")
}
