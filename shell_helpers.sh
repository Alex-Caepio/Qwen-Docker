# Shared bash helpers sourced by run, run-aa, and qwen-ui.
# shellcheck shell=bash

resolve_realpath() {
    local target="$1"
    local resolved=""
    if resolved="$(readlink -f "$target" 2>/dev/null)" && [[ -n "$resolved" ]]; then
        printf '%s\n' "$resolved"
        return 0
    fi
    local dir=""
    local base=""
    local hops=0
    while [[ -L "$target" ]]; do
        hops=$((hops + 1))
        if [[ $hops -gt 40 ]]; then
            return 1
        fi
        dir="$(cd -P "$(dirname "$target")" 2>/dev/null && pwd -P)" || return 1
        target="$(readlink "$target")" || return 1
        [[ "$target" == /* ]] || target="$dir/$target"
    done
    dir="$(cd -P "$(dirname "$target")" 2>/dev/null && pwd -P)" || return 1
    base="$(basename "$target")"
    if [[ "$dir" == "/" ]]; then
        printf '/%s\n' "$base"
    else
        printf '%s/%s\n' "$dir" "$base"
    fi
}

resolve_script_dir() {
    local src="${1:-${BASH_SOURCE[0]}}"
    local resolved=""
    resolved="$(resolve_realpath "$src")"
    dirname "$resolved"
}

qwen_lowercase() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

qwen_is_truthy() {
    case "$(qwen_lowercase "${1:-}")" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

qwen_validate_provider() {
    local raw="${1:-}"
    local label="${2:-провайдер}"
    local normalized=""
    normalized="$(qwen_lowercase "$raw")"
    case "$normalized" in
        aimlapi|openai)
            printf '%s\n' "$normalized"
            return 0
            ;;
        *)
            echo "Ошибка: недопустимый $label '$raw' (допустимо: aimlapi, openai)." >&2
            return 2
            ;;
    esac
}

qwen_validate_sec_mode() {
    local mode="${1:-}"
    local err_prefix="${2:-режим безопасности}"
    case "$mode" in
        auto|apparmor|unconfined|seccomp) return 0 ;;
        *)
            echo "Ошибка: недопустимый $err_prefix '$mode' (допустимо: auto, apparmor, unconfined, seccomp)." >&2
            return 2
            ;;
    esac
}

qwen_validate_client_net() {
    local net_mode="${1:-}"
    case "$net_mode" in
        bridge|host) return 0 ;;
        *)
            echo "Ошибка: недопустимое значение QWEN_CLIENT_NETWORK='$net_mode' (допустимо: bridge, host)." >&2
            return 2
            ;;
    esac
}

qwen_detect_docker_aa_enabled() {
    local docker_sec_opts="${1:-}"
    if [[ -n "$docker_sec_opts" ]]; then
        [[ "$docker_sec_opts" == *"name=apparmor"* ]]
        return $?
    fi
    [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == "Y" ]]
}

qwen_detect_apparmor_loaded() {
    local probe_image="${1:-}"
    local aa_profiles_out=""
    if aa_profiles_out=$(cat /sys/kernel/security/apparmor/profiles 2>/dev/null); then
        if grep -Eq '^[[:space:]]*qwen-browser([[:space:]]+\((enforce|kill)\)|[[:space:]]*$)' <<<"$aa_profiles_out"; then
            return 0
        fi
        return 1
    fi

    local aa_bin=""
    local aa_out=""
    if command -v aa-status >/dev/null 2>&1; then
        aa_bin="aa-status"
    elif [[ -x /usr/sbin/aa-status ]]; then
        aa_bin="/usr/sbin/aa-status"
    fi
    if [[ -n "$aa_bin" ]] && aa_out=$("$aa_bin" 2>/dev/null); then
        if awk '
            /profiles are in (enforce|kill) mode/ { enf=1; next }
            /profiles are in / { enf=0; next }
            enf && /^[[:space:]]*qwen-browser([[:space:]]|$)/ { found=1 }
            END { exit(found ? 0 : 1) }
        ' <<<"$aa_out"; then
            return 0
        fi
        return 1
    fi

    if [[ -n "$probe_image" ]] && docker image inspect "$probe_image" >/dev/null 2>&1 && \
       docker run --rm --security-opt apparmor=qwen-browser --entrypoint true "$probe_image" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

qwen_apparmor_restricts_userns() {
    [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && \
        [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == "1" ]]
}

qwen_has_apparmor_abi4() {
    [[ -f /etc/apparmor.d/abi/4.0 ]]
}

qwen_print_apparmor_load_hint() {
    local script_dir="$1"
    local has_abi4="$2"
    local restrict_userns="$3"
    if [[ "$has_abi4" -eq 1 ]]; then
        echo "Выполните: sudo apparmor_parser -r -W \"$script_dir/qwen-browser.apparmor\"" >&2
    elif [[ "$restrict_userns" -eq 0 && -f "$script_dir/qwen-browser-aa3.apparmor" ]]; then
        echo "Для AppArmor 3.x выполните: sudo apparmor_parser -r -W \"$script_dir/qwen-browser-aa3.apparmor\"" >&2
    else
        echo "Примечание: qwen-browser.apparmor требует AppArmor 4.0+ (abi/4.0 отсутствует; userns ограничен без AppArmor 4)." >&2
    fi
}
