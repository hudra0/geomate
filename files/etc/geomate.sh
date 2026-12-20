#!/bin/sh

# shellcheck shell=ash
# shellcheck disable=SC3043  # ash supports local variables
# shellcheck disable=SC2317  # Functions are called by OpenWrt's system
# shellcheck disable=SC2329  # Functions are invoked indirectly via config_foreach
# shellcheck disable=SC2155  # Combined declaration and assignment is fine for our use case
# shellcheck disable=SC1083  # nft syntax requires literal braces
# shellcheck disable=SC1091  # OpenWrt's /lib/functions.sh is not available during shellcheck
# shellcheck disable=SC2154  # Variables are assigned by OpenWrt's config_load
# shellcheck disable=SC2181  # Using $? is intentional for clarity in error handling

. /lib/functions.sh

GEOMATE_DATA_DIR="/etc/geomate.d"
GEOMATE_RUNTIME_DIR="${GEOMATE_DATA_DIR}/runtime"
GEOMATE_TMP_DIR="/tmp/geomate"
NFT_ERROR_LOG="/tmp/geomate_nft_errors.log"
NFT_SET_PREFIX="geomate_"
SETS_LOCK="${GEOMATE_TMP_DIR}/sets.lock"           # Held while IP lists or sets are rewritten
BUILT_CONFIG_DIR="${GEOMATE_TMP_DIR}/config"       # Copy of the configuration the running sets were built from
UCI_PENDING_CHANGES="/tmp/.uci/geomate"            # Changes of uci set without commit, applied by every uci read
PID_FILE="/var/run/geomate.pid"                    # PID of the run loop, written by procd and run
LOADING_FLAG="/tmp/geomate_loading"                # Present while a start builds the table
IP_CACHE_FILE="/tmp/geomate_ip_cache.json"         # Lookup cache of the web interface (luci.geomate)
GEO_RESTART_FLAG="${GEOMATE_TMP_DIR}/geo_restart_needed"  # geolocate.sh under the loop: reload_geo failed
# Fast geolocation: answers/<filter name>.json holds the ip-api answers of a filter that
# its geo data file lacks so far, in the line format of that file. RAM only, kept across
# stop and start
FAST_DIR="${GEOMATE_TMP_DIR}/fast"
FAST_TICK=2                   # Seconds between two looks of the fast geolocation at the counter pending_new
FAST_MAX_ANSWERS=2000         # Answer lines it keeps in RAM; it sends no request beyond
FAST_LOCK_WAIT=10             # Seconds it waits for the sets lock
FAST_FAIL_PAUSE='30 120 600'  # Seconds without a request after the first, the second and each further failed one
CHECK_INTERVAL=1800  # Default loop interval in seconds, loaded from UCI
harvest_refresh_per_day=0  # Timestamp refresh age per expiry day; at least one hour, at most one day
debug_level=0

# Wrapper for nft commands with error logging
# Logs failed commands to error log file for debugging
nft_exec() {
    local result rv
    result=$(nft "$@" 2>&1)
    rv=$?
    if [ $rv -ne 0 ]; then
        log_and_print "nft command failed: nft $*" 0
        log_and_print "Error: $result" 0
        printf '[%s] nft %s -> Error: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" "$result" >> "$NFT_ERROR_LOG"
    fi
    return $rv
}

# Load configuration settings
load_config() {
    config_load 'geomate'
    config_get debug_level global debug_level '0'
    config_get strict_mode global strict_mode '0'
    config_get operational_mode global operational_mode 'dynamic'
    config_get geolocation_mode global geolocation_mode 'frequent'
    config_get CHECK_INTERVAL global check_interval '1800'
    case "$CHECK_INTERVAL" in ''|*[!0-9]*) CHECK_INTERVAL=1800 ;; esac
    # Strip leading zeros before arithmetic (ash otherwise treats them as octal).
    while [ "${CHECK_INTERVAL#0}" != "$CHECK_INTERVAL" ]; do CHECK_INTERVAL="${CHECK_INTERVAL#0}"; done
    case "$CHECK_INTERVAL" in '') CHECK_INTERVAL=0 ;; ?????*) CHECK_INTERVAL=3600 ;; esac
    [ "$CHECK_INTERVAL" -ge 300 ] || CHECK_INTERVAL=300
    [ "$CHECK_INTERVAL" -le 3600 ] || CHECK_INTERVAL=3600
    # Static mode keeps its hourly loop and the existing 30-60 minute scheduler.
    [ "$operational_mode" != static ] || CHECK_INTERVAL=1800
}

# Log messages and optionally print them based on the debug level
log_and_print() {
    local message="$1"
    local level="${2:-1}"
    if [ "$level" -le "$debug_level" ]; then
        logger -t geomate "$message"
        echo "geomate: $message"
    fi
}

# Lock shared by the loop's harvest, the 'harvest' command and the live reload, so
# they never rewrite the same IP list or set at once. The lock is a symlink to the
# owner's PID, which ln creates atomically. The lock of an owner that is gone is taken
# over by one waiter only: mkdir of a claim named after that owner is atomic, and only
# the claim holder removes a lock of that owner, so no waiter deletes a newer lock.
# A claim left by a process killed inside it is removed at the next service start.
# $1: seconds to wait, default 60. A caller that names them can do without the lock: it
# gets no error message
acquire_sets_lock() {
    local owner claim took_over waited=0 limit="${1:-60}"
    mkdir -p "$GEOMATE_TMP_DIR"
    until ln -snT "$$" "$SETS_LOCK" 2>/dev/null; do
        owner=$(readlink "$SETS_LOCK" 2>/dev/null)
        claim="${SETS_LOCK}.stale.${owner}"
        if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null && mkdir "$claim" 2>/dev/null; then
            took_over=0
            if [ "$(readlink "$SETS_LOCK" 2>/dev/null)" = "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
                rm -f "$SETS_LOCK"
                took_over=1
            fi
            rmdir "$claim"
            [ "$took_over" -eq 1 ] && log_and_print "Took over stale lock $SETS_LOCK of PID $owner" 1
            continue
        fi
        [ "$waited" -eq 0 ] && log_and_print "Waiting for lock $SETS_LOCK held by PID ${owner:-?}" 2
        if [ "$waited" -ge "$limit" ]; then
            if [ -n "$1" ]; then
                log_and_print "Lock $SETS_LOCK still held by PID ${owner:-?} after $limit s" 2
            else
                log_and_print "Error: lock $SETS_LOCK still held by PID ${owner:-?} after 60 s" 0
            fi
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

release_sets_lock() {
    rm -f "$SETS_LOCK"
}

# Copy the live configuration file into directory $1, plus the pending uci changes
# (as file "pending"), which config_load and show_config apply on top of it
copy_config() {
    mkdir -p "$1" && cp "${UCI_CONFIG_DIR:-/etc/config}/geomate" "$1/geomate" || return 1
    if [ -f "$UCI_PENDING_CHANGES" ]; then
        cp "$UCI_PENDING_CHANGES" "$1/pending"
    else
        : > "$1/pending"
    fi
}

# Configuration as 'uci show' lines, with the section IDs that config_load uses.
# $1: configuration directory, default the live one
show_config() {
    local dir="${1:-$UCI_CONFIG_DIR}"
    uci ${dir:+-c "$dir"} -q -X show geomate
}

# Check if an IP is a valid public IP (not private/reserved)
# Returns 0 (true) for public IPs, 1 (false) for private/invalid IPs
is_valid_public_ip() {
    local ip="$1"
    case "$ip" in
        # Private networks (RFC 1918)
        10.*) return 1 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 1 ;;
        192.168.*) return 1 ;;
        # Loopback
        127.*) return 1 ;;
        # Link-local
        169.254.*) return 1 ;;
        # Reserved/Invalid
        0.*) return 1 ;;
        # Multicast and reserved
        224.*|225.*|226.*|227.*|228.*|229.*|230.*|231.*) return 1 ;;
        232.*|233.*|234.*|235.*|236.*|237.*|238.*|239.*) return 1 ;;
        # Future use
        240.*|241.*|242.*|243.*|244.*|245.*|246.*|247.*) return 1 ;;
        248.*|249.*|250.*|251.*|252.*|253.*|254.*|255.*) return 1 ;;
        # Valid public IP
        *) return 0 ;;
    esac
}

# Clean up expired IPs from IP lists based on ip_expiry_days setting per filter
# Format: IP or IP,timestamp - IPs without timestamp are treated as "today"
# One awk pass; the list is rewritten only when its content changed (flash)
cleanup_expired_ips_for_filter() {
    local name="$1"
    local ip_list="$2"
    local expiry_days="$3"
    local tmp="${GEOMATE_TMP_DIR}/expiry.$$"
    local removed_count=0 kept_count=0 ip timestamp
    
    # If expiry is 0 or not set, do nothing (disabled)
    [ -z "$expiry_days" ] || [ "$expiry_days" = "0" ] && return 0
    
    [ ! -f "$ip_list" ] && return 0
    
    log_and_print "Cleaning up expired IPs for $name (expiry: $expiry_days days)" 2
    
    # A line without timestamp gets the current time (won't be expired), a line with a
    # numeric timestamp before the cutoff is dropped (blanks around the number allowed, as
    # by the shell test of older versions), any other line is kept as IP,timestamp.
    # The counts go to ${tmp}.counts, the dropped IPs to ${tmp}.removed (debug level 3)
    mkdir -p "$GEOMATE_TMP_DIR"
    # An IP can become active while timestamp refresh is gated. Keep it until the
    # next refresh instead of expiring an address still present in a collected set.
    config_foreach list_shared_dynamic_sets 'geo_filter' '' "$ip_list" |
        sed -n '/elements = {/,/}/p' | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u > "${tmp}.active"
    awk -v now="$(date +%s)" -v days="$expiry_days" -v verbose="$((debug_level >= 3))" \
        -v counts="${tmp}.counts" -v removed_file="${tmp}.removed" -v active_file="${tmp}.active" '
        BEGIN {
            cutoff = now - days * 86400; printf "" > removed_file
            while ((getline ip < active_file) > 0) active[ip] = 1
            close(active_file)
        }
        $0 == "" { next }
        {
            i = index($0, ",")
            if (i) { ip = substr($0, 1, i - 1); ts = substr($0, i + 1) } else { ip = $0; ts = now }
            if (!(ip in active) && ts ~ /^[[:space:]]*[-+]?[0-9]+[[:space:]]*$/ && ts + 0 < cutoff) {
                removed++
                if (verbose) print ip, ts > removed_file
                next
            }
            print ip "," ts
            kept++
        }
        END { print removed + 0, kept + 0 > counts }' "$ip_list" > "$tmp" || {
        log_and_print "Error: failed to check $ip_list of $name for expired IPs" 0
        rm -f "$tmp" "${tmp}.counts" "${tmp}.removed" "${tmp}.active"
        return 1
    }
    read -r removed_count kept_count < "${tmp}.counts"
    while read -r ip timestamp; do
        log_and_print "  Removed expired IP: $ip (last seen: $timestamp)" 3
    done < "${tmp}.removed"
    
    if cmp -s "$tmp" "$ip_list"; then
        rm -f "$tmp"
    elif ! mv "$tmp" "$ip_list"; then
        log_and_print "Error: failed to update IP list $ip_list of $name" 0
        rm -f "$tmp" "${tmp}.counts" "${tmp}.removed" "${tmp}.active"
        return 1
    fi
    rm -f "${tmp}.counts" "${tmp}.removed" "${tmp}.active"
    
    [ "$removed_count" -gt 0 ] && log_and_print "Removed $removed_count expired IPs for $name, kept $kept_count" 1
    
    return 0
}

# Process all filters and clean up expired IPs
cleanup_all_expired_ips() {
    log_and_print "Checking for expired IPs in all filters..." 2
    config_load 'geomate'
    config_foreach cleanup_filter_ips 'geo_filter'
}

# Helper function called by config_foreach
cleanup_filter_ips() {
    local name ip_list expiry_days enabled
    config_get name "$1" 'name'
    config_get ip_list "$1" 'ip_list'
    config_get expiry_days "$1" 'ip_expiry_days' '0'
    config_get enabled "$1" 'enabled' '0'
    
    # Only process enabled filters with expiry > 0
    [ "$enabled" = "1" ] && [ "$expiry_days" != "0" ] && \
        cleanup_expired_ips_for_filter "$name" "$ip_list" "$expiry_days"
}

# Set up necessary directories for Geomate
setup_geomate_d() {
    if [ ! -d "$GEOMATE_DATA_DIR" ]; then
        log_and_print "Creating $GEOMATE_DATA_DIR directory" 1
        mkdir -p "$GEOMATE_DATA_DIR"
        if [ $? -ne 0 ]; then
            log_and_print "Failed to create $GEOMATE_DATA_DIR directory" 0
            return 1
        fi
    fi

    mkdir -p "$GEOMATE_RUNTIME_DIR"
    chmod 755 "$GEOMATE_RUNTIME_DIR"

    mkdir -p "$GEOMATE_TMP_DIR"
    chmod 755 "$GEOMATE_TMP_DIR"

    config_load 'geomate'
    config_foreach create_empty_ip_list 'geo_filter'
    chmod 755 "$GEOMATE_DATA_DIR"
    find "$GEOMATE_DATA_DIR" -type f -exec chmod 644 {} \;
}

# Create an empty IP list
create_empty_ip_list() {
    local name ip_list
    config_get name "$1" 'name'
    config_get ip_list "$1" 'ip_list'

    [ -n "$ip_list" ] || { log_and_print "Filter $name has no ip_list configured, skipping IP list creation" 1; return 0; }

    if [ ! -f "$ip_list" ]; then
        log_and_print "Creating empty IP list file for $name: $ip_list" 2
        touch "$ip_list"
    fi
}

# Return 0 when nft is 1.1.1 or newer. The fast geolocation reads one named counter every
# few seconds, and an older nft has no cache filter for 'list counter': it loads the whole
# ruleset of all tables with every set element for it. A version that cannot be read
# counts as too old
nft_lists_one_counter() {
    local version
    version=$(nft --version 2>/dev/null)
    case "$version" in nftables\ v*) ;; *) return 1 ;; esac
    version="${version#nftables v}"
    version="${version%% *}"
    case "$version" in
        *[!0-9.]*|.*|*.|*..*) return 1 ;;
        0.*|1.0|1.0.*|1.1|1.1.0) return 1 ;;
        [0-9]*.[0-9]*) return 0 ;;
    esac
    return 1
}

# Set up nftables rules and filters
setup_nftables_and_filters() {
    log_and_print "Setting up nftables rules and filters..." 1
    
    # Log operational mode
    if [ "$operational_mode" = "monitor" ]; then
        log_and_print "Running in MONITOR MODE - connections will be tracked but NOT blocked" 0
    fi
    
    # Every rebuild starts with an empty nft error log (nft_exec appends to it) and without
    # the markers of rejected allowed and blocked IP lists (add_filter_entries) and the
    # geo data stamps of reload_geo
    : > "$NFT_ERROR_LOG"
    rm -f "$GEOMATE_TMP_DIR"/*.entries_failed "$GEOMATE_TMP_DIR"/*.geo_stamp

    # Delete existing table and recreate it
    nft delete table inet geomate 2>/dev/null
    nft_exec add table inet geomate
    nft_exec add chain inet geomate forward { type filter hook forward priority -150 \; policy accept \; }
    nft_exec add chain inet geomate prerouting { type filter hook prerouting priority -150 \; policy accept \; }

    # Fast geolocation: one counter for all filters, which rises with each server a filter
    # adds to its _pending set (add_pending_set). Only where new servers are geolocated
    # between the daily runs and reach an IP list: in frequent mode, outside static mode.
    # nft is called directly: an entry in $NFT_ERROR_LOG would turn every later reload and
    # reload_geo into a restart, while this failure only leaves the fast geolocation off.
    # fast_lane_filters counts the filters that got their _pending set and rule
    local error_output nl='
'
    fast_lane_on=0
    fast_lane_filters=0
    if [ "$geolocation_mode" = "frequent" ] && [ "$operational_mode" != "static" ]; then
        if ! nft_lists_one_counter; then
            log_and_print "Fast geolocation is off: needs nftables 1.1.1 or newer" 0
        elif error_output=$(nft add counter inet geomate pending_new 2>&1); then
            fast_lane_on=1
        else
            log_and_print "Fast geolocation is off: ${error_output%%"$nl"*}" 0
        fi
    fi

    # Set up filters from configuration
    config_load 'geomate'
    config_foreach setup_geo_filter 'geo_filter'
    config_foreach create_dynamic_set 'geo_filter'

    # Add a catch-all rule based on strict_mode - but not in monitor mode
    if [ "$operational_mode" = "monitor" ]; then
        log_and_print "Monitor mode: No blocking rules will be applied" 1
    elif [ "$strict_mode" = "1" ]; then
        log_and_print "Strict mode enabled: No default forward policy set" 1
    else
        nft_exec add rule inet geomate forward counter accept
        log_and_print "Normal mode: Default forward policy set to accept" 1
    fi

    log_and_print "nftables rules and filters set up successfully" 1

    # Invalidate cache
    rm -f "$IP_CACHE_FILE"
    if [ $? -eq 0 ]; then
        log_and_print "Cache invalidated by deleting $IP_CACHE_FILE" 2
    else
        log_and_print "Failed to invalidate cache by deleting $IP_CACHE_FILE" 1
    fi

    verify_nftables_rules
}

# Helper function to collect allowed_region entries
append_allowed_region() {
    allowed_regions="$allowed_regions $1"
}

# Return 0 when $1 is a dotted IPv4 address: four decimal octets 0-255, no leading zeros
is_ipv4_addr() {
    local IFS=. octet
    case "$1" in
        *[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    set -- $1
    [ $# -eq 4 ] || return 1
    for octet in "$@"; do
        case "$octet" in
            [0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;;
            *) return 1 ;;
        esac
    done
}

# Return 0 when $1 is an IPv4 address, a.b.c.d/0-32 or a.b.c.d-e.f.g.h
is_ipv4_entry() {
    case "$1" in
        */*)
            case "${1#*/}" in
                [0-9]|[12][0-9]|3[0-2]) is_ipv4_addr "${1%/*}" ;;
                *) return 1 ;;
            esac
            ;;
        *-*) is_ipv4_addr "${1%-*}" && is_ipv4_addr "${1#*-}" ;;
        *) is_ipv4_addr "$1" ;;
    esac
}

# Build the nft match for the Source IP of a filter into the global src_match, shared
# by the forward and the prerouting rules. $1: the src_ip value, entries separated by
# whitespace (config_get joins a 'list src_ip' with spaces).
#   empty: src_match='' (all devices)
#   one entry without '!', or whitespace only: 'ip saddr <value>', passed to nft
#   unchecked as before
#   otherwise every entry, after an optional '!=' or '!' (exception), must be an IPv4
#   address, a.b.c.d/0-32 or a.b.c.d-e.f.g.h. Duplicates are dropped. Like qosmate's
#   gen_rule: 'ip saddr != <exceptions>' first, then 'ip saddr <entries>'; one value
#   without braces, several as '{ a, b }'
#   any other value, such as nft's own '!= a.b.c.d' or '{ a, b }': 'ip saddr <value>'
#   unchecked as before, so nft decides. Dropping only the bad entries could match
#   more devices; a value nft rejects leaves the filter without rules
# Sets src_exceptions_only to 1 when the value has exceptions only, else 0.
# Returns 1 when a value with several entries or '!' was passed to nft unchecked
build_src_match() {
    local value="$1" entry addr pos="" neg="" glob_off=0
    src_match=""
    src_exceptions_only=0
    [ -n "$value" ] || return 0

    # Split at whitespace without expanding wildcards, then restore the -f state
    case "$-" in *f*) glob_off=1 ;; esac
    set -f
    set -- $value
    [ "$glob_off" -eq 1 ] || set +f

    if [ $# -le 1 ]; then
        case "$1" in
            '!'*) ;;
            *) src_match="ip saddr $value"; return 0 ;;
        esac
    fi

    for entry in "$@"; do
        case "$entry" in
            '!='*) addr="${entry#!=}" ;;
            '!'*) addr="${entry#!}" ;;
            *) addr="$entry" ;;
        esac
        is_ipv4_entry "$addr" || { src_match="ip saddr $value"; return 1; }
        if [ "$addr" = "$entry" ]; then
            case "$pos " in *" $addr "*) ;; *) pos="$pos $addr" ;; esac
        else
            case "$neg " in *" $addr "*) ;; *) neg="$neg $addr" ;; esac
        fi
    done

    pos="${pos# }"
    neg="${neg# }"
    case "$neg" in *' '*) neg="{ ${neg// /, } }" ;; esac
    case "$pos" in *' '*) pos="{ ${pos// /, } }" ;; esac
    [ -n "$neg" ] && src_match="ip saddr != $neg"
    if [ -n "$pos" ]; then
        src_match="${src_match:+$src_match }ip saddr $pos"
    else
        src_exceptions_only=1
    fi
    return 0
}

# Return 0 when filter name $1 is not empty and has only letters, digits, spaces, '_',
# '.' and '-' (filter_set_name in luci.geomate), and set set_name to the nft set name
# prefix of the filter, with '_' for each space. Any other character could end the nft
# command that carries a set name (';', a line break) or lead the geo data file name out
# of $GEOMATE_DATA_DIR ('/'). Otherwise set set_name to '' and return 1
filter_set_name() {
    set_name=""
    case "$1" in
        ''|*[!A-Za-z0-9_\ .-]*) return 1 ;;
    esac
    set_name="${NFT_SET_PREFIX}${1// /_}"
}

# Return 0 when $1, the value of a rule option (protocol, src_ip, src_port, dest_port),
# has only characters of the forms nft accepts there: letters, digits, spaces and
# . , : / _ - ! = < > & | ^ { } @. nft joins its arguments into one command line, where
# ';' or a line break starts another command (such as 'flush ruleset', which would also
# hit fw4 and qosmate) and '#' cuts off the rest of the rule
is_nft_rule_value() {
    case "$1" in
        *[!A-Za-z0-9\ .,:/_!=\<\>\&\|^{}@-]*) return 1 ;;
    esac
}

# Return 1 when a rule option of filter section $1 fails is_nft_rule_value; the option
# is then in bad_option, its value in bad_value
check_rule_options() {
    for bad_option in protocol src_ip src_port dest_port; do
        config_get bad_value "$1" "$bad_option"
        is_nft_rule_value "$bad_value" || return 1
    done
}

# Log a value that must not reach nft on level 0 and add it to $NFT_ERROR_LOG as
# '<subject>: <value> -> Error: <error>'. $1: subject, $2: value, $3: error, $4: the set
# whose reference marks the filter in the status ("nftables error"), empty for none.
# Characters outside printable ASCII show as '?', so each entry stays one line
report_nft_input_error() {
    local subject value
    subject=$(printf '%s' "$1" | tr -c ' -~' '?')
    value=$(printf '%s' "$2" | tr -c ' -~' '?')
    log_and_print "Error: $subject '$value': $3" 0
    printf '[%s] %s: %s -> Error: %s%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$subject" "$value" "$3" "${4:+ (@$4)}" >> "$NFT_ERROR_LOG"
}

# Build the nft match of a filter's traffic into the global base_rule, shared by the
# forward and the prerouting rules: Source IP (build_src_match), protocol and ports.
# $1: protocol, $2: src_ip, $3: src_port, $4: dest_port; a port 'any' is no port.
#   one protocol and ports: '<protocol> sport <ports> <protocol> dport <ports>'
#   protocols without ports: 'meta l4proto udp', or for several separated by spaces
#   ('tcp udp') 'meta l4proto { tcp, udp }'. nft has no match by a bare protocol name
#   ports without a protocol or with several protocols: 'meta l4proto { tcp, udp } th
#   sport <ports> th dport <ports>', with the given protocols if any. nft has no port
#   match without a protocol
#   neither: the Source IP only (all traffic)
# The last three apply only when every word of the protocol is a name in the case below
# or a number. Any other protocol, such as 'meta l4proto udp' or 'udp dport 3074', is an
# nft expression written by hand and goes into the rule unchanged, as in older versions.
# Sets proto_only to 1 for a protocol without ports and a Source IP that names devices,
# to 2 when the Source IP is empty or has exceptions only (the match would cover every
# device and the replies of the servers too), else to 0.
# Sets rx_rule to the match of the servers' replies to the filter's devices (forward
# chain, capability rx_counters): the same match with 'ip daddr' for each 'ip saddr' and
# the ports swapped (src_port as dport, dest_port as sport), the protocol kept. rx_ok is
# 1, or 0 with an empty rx_rule for a protocol written as an nft expression, which has
# no known direction to swap.
# Returns the status of build_src_match, which also sets src_exceptions_only
build_base_rule() {
    local protocol="$1" src_port="$3" dest_port="$4" has_sport=0 rv=0
    local port_proto="$1" l4proto word proto_list=1 src_first glob_off=0
    local proto_part rx_sport="" rx_dport=""
    proto_only=0
    rx_rule=""
    rx_ok=0
    build_src_match "$2" || rv=1
    base_rule="$src_match"
    [ "$src_port" = "any" ] && src_port=""
    [ "$dest_port" = "any" ] && dest_port=""

    # Split Source IP and protocol at whitespace without expanding wildcards (as
    # build_src_match)
    case "$-" in *f*) glob_off=1 ;; esac
    set -f
    set -- $2
    src_first="$1"
    set -- $protocol
    [ "$glob_off" -eq 1 ] || set +f
    for word in "$@"; do
        case "$word" in
            tcp|udp|udplite|sctp|dccp|icmp|igmp|esp|ah|comp|gre|[0-9]|[0-9][0-9]|[0-9][0-9][0-9]) ;;
            *) proto_list=0 ;;
        esac
    done
    l4proto="$*"
    [ $# -gt 1 ] && l4proto="{ ${l4proto// /, } }"

    if [ "$proto_list" -eq 0 ] || { [ $# -eq 1 ] && [ -n "$src_port$dest_port" ]; }; then
        base_rule="$base_rule $protocol"
    elif [ -n "$src_port$dest_port" ]; then
        [ -n "$l4proto" ] || l4proto="{ tcp, udp }"
        base_rule="$base_rule meta l4proto $l4proto th"
        port_proto="th"
    elif [ -n "$l4proto" ]; then
        base_rule="$base_rule meta l4proto $l4proto"
        # No device: empty or whitespace only, exceptions only, or a value passed to nft
        # unchecked that starts with one ('!= 192.168.1.5')
        proto_only=1
        if [ -z "$src_first" ] || [ "$src_exceptions_only" -eq 1 ]; then
            proto_only=2
        elif [ "$rv" -eq 1 ]; then
            case "$src_first" in '!'*) proto_only=2 ;; esac
        fi
    fi
    proto_part="${base_rule#"$src_match"}"

    # Include src_port in the rule if set
    if [ -n "$src_port" ]; then
        has_sport=1
        # Check if multiple values (separated by space) - need braces
        if echo "$src_port" | grep -q ' '; then
            src_port=$(echo "$src_port" | tr ' ' ',')
            base_rule="$base_rule sport { $src_port }"
            rx_dport="dport { $src_port }"
        else
            # Single value (port or range) - no braces needed
            base_rule="$base_rule sport $src_port"
            rx_dport="dport $src_port"
        fi
    fi

    # Include dest_port in the rule if set
    if [ -n "$dest_port" ]; then
        [ "$has_sport" = "1" ] && base_rule="$base_rule $port_proto"
        # Check if multiple values (separated by space) - need braces
        if echo "$dest_port" | grep -q ' '; then
            dest_port=$(echo "$dest_port" | tr ' ' ',')
            base_rule="$base_rule dport { $dest_port }"
            rx_sport="sport { $dest_port }"
        else
            # Single value (port or range) - no braces needed
            base_rule="$base_rule dport $dest_port"
            rx_sport="sport $dest_port"
        fi
    fi

    # The replies: Source IP entries as destinations, then the protocol and the swapped
    # ports, in the order of base_rule
    if [ "$proto_list" -eq 1 ]; then
        rx_ok=1
        rx_rule="${src_match//ip saddr /ip daddr }$proto_part"
        [ -n "$rx_sport" ] && rx_rule="$rx_rule $rx_sport"
        [ -n "$rx_dport" ] && rx_rule="$rx_rule${rx_sport:+ $port_proto} $rx_dport"
    fi
    return "$rv"
}

# Return 1 when $1, which passed is_ipv4_entry, is a range a.b.c.d-e.f.g.h whose first
# address is above its last one: nft rejects it with the whole element list
ipv4_range_ordered() {
    case "$1" in *-*) ;; *) return 0 ;; esac
    local IFS=.
    set -- ${1%-*} ${1#*-}
    [ $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 )) -le $(( ($5 << 24) + ($6 << 16) + ($7 << 8) + $8 )) ]
}

# awk functions for set elements, shared by merge_set_entries and split_geo_data.
# ip2n(a): address a.b.c.d as a number. parse_entry(t): set e_lo and e_hi to the first
# and last address of t; return 1 for an address, 2 for a prefix or range, 0 for a
# host name. The addresses passed check_set_entries, so each has one spelling
AWK_IPV4_ENTRY='
function ip2n(a,    o) { split(a, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
function parse_entry(t,    q, size) {
    if (t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { e_lo = e_hi = ip2n(t); return 1 }
    if (t ~ /^[0-9.]+\/[0-9]+$/) {
        split(t, q, "/")
        size = 2 ^ (32 - q[2])
        e_lo = int(ip2n(q[1]) / size) * size
        e_hi = e_lo + size - 1
        return 2
    }
    if (t ~ /^[0-9.]+-[0-9.]+$/) { split(t, q, "-"); e_lo = ip2n(q[1]); e_hi = ip2n(q[2]); return 2 }
    return 0
}'

# The _allowed and _blocked sets have no auto-merge, so nft rejects overlapping elements.
# Drop the entries of element list $3 (option $2 of filter $1) that lie inside another
# entry (of two equal ones the later one) and merge partly overlapping entries into one
# range at the place of the first. Host names stay. Prints a log line per change, then
# the new list as the last line.
# Only prefixes and ranges are compared pair by pair: an address lies inside an equal
# address (first[] finds the first one) or a prefix or range, and an address that lies
# inside no other entry overlaps none, so only prefixes and ranges are merged
merge_set_entries() {
    awk -v filter="$1" -v option="$2" -v list="$3" "$AWK_IPV4_ENTRY"'
        function n2ip(n) { return int(n / 16777216) "." int(n / 65536) % 256 "." int(n / 256) % 256 "." n % 256 }
        BEGIN {
            n = split(list, tok, ",")
            for (i = 1; i <= n; i++) {
                kind[i] = parse_entry(tok[i]); lo[i] = e_lo; hi[i] = e_hi
                if (kind[i] == 1 && !(tok[i] in first)) first[tok[i]] = i
                else if (kind[i] == 2) rng[++r] = i
            }
            for (i = 1; i <= n; i++) {
                if (!kind[i]) continue
                # j: the first entry that contains entry i, n + 1 for none
                j = n + 1
                a = (kind[i] == 1 ? tok[i] : (lo[i] == hi[i] ? n2ip(lo[i]) : ""))
                if ((a in first) && first[a] < i) j = first[a]
                for (c = 1; c <= r && rng[c] < j; c++) {
                    k = rng[c]
                    if (k == i || lo[k] > lo[i] || hi[i] > hi[k]) continue
                    if (k < i || lo[k] < lo[i] || hi[i] < hi[k]) j = k
                }
                if (j <= n) {
                    printf "Filter %s: %s entry %s lies inside %s, skipped\n", filter, option, tok[i], tok[j]
                    drop[i] = 1
                } else if (kind[i] == 2) kept[++m] = i
            }
            # Sort the remaining prefixes and ranges by first address (insertion sort)
            for (a = 2; a <= m; a++) {
                k = kept[a]
                for (b = a - 1; b >= 1 && lo[kept[b]] > lo[k]; b--) kept[b + 1] = kept[b]
                kept[b + 1] = k
            }
            for (a = 1; a <= m; a = b) {
                lead = kept[a]; top = hi[lead]; names = tok[lead]
                for (b = a + 1; b <= m && lo[kept[b]] <= top; b++) {
                    k = kept[b]
                    names = names ", " tok[k]
                    if (hi[k] > top) top = hi[k]
                    if (k < lead) { drop[lead] = 1; lead = k } else drop[k] = 1
                }
                if (b > a + 1) {
                    tok[lead] = n2ip(lo[kept[a]]) "-" n2ip(top)
                    printf "Filter %s: %s entries %s overlap, merged into %s\n", filter, option, names, tok[lead]
                }
            }
            for (i = 1; i <= n; i++) if (!drop[i]) out = out (out == "" ? "" : ",") tok[i]
            print out
        }'
}

# Turn the value of a set option into an element list nft accepts. Sets set_entries to
# the kept tokens, comma-separated. $1: filter name, $2: option name, $3: set name,
# $4: value, entries separated by commas, tokens of an entry by whitespace, $5: 1 to log
# skipped and merged entries and add skipped ones to $NFT_ERROR_LOG, 0 to stay quiet.
# A token is kept when it is an IPv4 address, a.b.c.d/0-32 or an ordered range
# a.b.c.d-e.f.g.h, or a host name, which nft resolves when it loads the set: letters,
# digits, '.' and '-', with a letter, and with a dot unless it is its entry's only token,
# so the nft keywords of a broken entry such as '1.1.1.1; flush ruleset' never reach nft.
# Any other token would make nft reject the whole list or inject nft commands
check_set_entries() {
    local name="$1" option="$2" set="$3" value="$4" report="$5"
    local part token count line result kept="" glob_off=0 IFS nl='
'
    case "$-" in *f*) glob_off=1 ;; esac
    set -f
    IFS=,
    for part in $value; do
        unset IFS  # split at whitespace; the local IFS ends with the function
        count=0
        for token in $part; do count=$((count + 1)); done
        for token in $part; do
            if is_ipv4_entry "$token" && ipv4_range_ordered "$token"; then
                kept="$kept,$token"
                continue
            fi
            case "$token" in
                *[!A-Za-z0-9.-]*|[.-]*|*[.-]) ;;
                *[A-Za-z]*.*|*.*[A-Za-z]*) kept="$kept,$token"; continue ;;
                *[A-Za-z]*) [ "$count" -eq 1 ] && { kept="$kept,$token"; continue; } ;;
            esac
            [ "$report" -eq 1 ] || continue
            log_and_print "Error: filter $name, $option: skipped '$token', not an IPv4 address, prefix, range or host name" 0
            printf '[%s] %s of filter %s: %s -> Error: not an IPv4 address, prefix, range or host name, skipped (@%s)\n' \
                "$(date '+%Y-%m-%d %H:%M:%S')" "$option" "$name" "$token" "$set" >> "$NFT_ERROR_LOG"
        done
    done
    kept="${kept#,}"

    # Overlaps are only possible with several entries or a range
    case "$kept" in
        *[,-]*)
            if result=$(merge_set_entries "$name" "$option" "$kept"); then
                kept="${result##*"$nl"}"
                IFS="$nl"
                if [ "$report" -eq 1 ] && [ "$result" != "$kept" ]; then
                    for line in ${result%"$nl"*}; do log_and_print "$line" 1; done
                fi
            else
                log_and_print "Error: failed to check the $option entries of $name for overlaps" 0
            fi
            ;;
    esac
    [ "$glob_off" -eq 1 ] || set +f
    set_entries="$kept"
}

# Element lists of filter section $1 for its sets, shared by the start, the live reload
# and the loop harvest (check_set_entries): sets allowed_entries from the allowed_ip list
# and blocked_entries from the blocked_ip list plus the older comma-separated blocked_ips
# option. $2: filter name, $3: set name prefix, $4: 1 to report skipped and merged
# entries, 0 to stay quiet
filter_set_entries() {
    local allowed_ips="" blocked_ips="" legacy_blocked option=blocked_ip set_entries
    config_list_foreach "$1" 'allowed_ip' append_allowed_ip
    check_set_entries "$2" allowed_ip "${3}_allowed" "$allowed_ips" "$4"
    allowed_entries="$set_entries"
    config_list_foreach "$1" 'blocked_ip' append_blocked_ip
    config_get legacy_blocked "$1" 'blocked_ips'
    # Messages name the option the entries come from, both when both are set
    if [ -z "$blocked_ips" ]; then
        option=blocked_ips
    elif [ -n "$legacy_blocked" ]; then
        option=blocked_ip/blocked_ips
    fi
    check_set_entries "$2" "$option" "${3}_blocked" "${blocked_ips}${legacy_blocked}" "$4"
    blocked_entries="$set_entries"
}

# Add element list $2 (filter_set_entries) to set $1 at start; $3: allowed or blocked,
# for the log. When nft rejects the list (such as a host name that does not resolve),
# log it with the set reference that marks the filter in the status, write the marker
# that tells the loop harvest the list is not in the set, and return 1
add_filter_entries() {
    local error_output nl='
'
    [ -n "$2" ] || return 0
    log_and_print "Manually adding $3 IPs: $2" 2
    error_output=$(nft add element inet geomate "$1" { "$2" } 2>&1) && return 0
    log_and_print "Error: nft rejected the $3 IPs of set $1: $error_output" 0
    # First line only: nft repeats the whole command after it
    printf '[%s] nft add element inet geomate %s { %s } -> Error: %s (@%s)\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$1" "$2" "${error_output%%"$nl"*}" "$1" >> "$NFT_ERROR_LOG"
    : > "${GEOMATE_TMP_DIR}/${1}.entries_failed"
    return 1
}

# Fast geolocation: set <set name>_pending of a filter and the forward rule that fills it.
# $1: filter name, $2: set name prefix, $3: base rule. The rule adds each server the
# filter's devices send to and that has no verdict to the set, where it stays for a
# minute ('add' does not refresh it), and counts each new element in pending_new. It
# follows the accept and the drop rule of the filter, so servers in _allowed and _blocked
# never reach it; monitor mode has no drop rule and matches _blocked itself. A full set
# ends the rule at 'add': the packet goes on to the next rule as without it. An element
# with a timeout of its own, which only nft adds, keeps the rule from adding the address.
# nft is called directly and a failure only logged, as for the counter: it leaves the fast
# geolocation off for this filter and nothing else
add_pending_set() {
    local error_output not_blocked="" nl='
'
    [ "$operational_mode" != "monitor" ] || not_blocked="ip daddr != @${2}_blocked"
    if error_output=$(nft add set inet geomate "${2}_pending" \
        { type ipv4_addr\; size 256\; flags dynamic,timeout\; timeout 1m\; } 2>&1); then
        if error_output=$(nft add rule inet geomate forward "$3" $not_blocked ip daddr != @"${2}"_pending \
            add @"${2}"_pending { ip daddr } counter name pending_new 2>&1); then
            fast_lane_filters=$((fast_lane_filters + 1))
            return 0
        fi
        # Without its rule the set would tell the web interface that the filter has one
        nft delete set inet geomate "${2}_pending" 2>/dev/null
    fi
    log_and_print "Fast geolocation is off for $1: ${error_output%%"$nl"*}" 0
}

# Set up a geo filter based on configuration
setup_geo_filter() {
    local name protocol src_ip src_port dest_port enabled
    local allowed_entries blocked_entries
    local allowed_regions=""
    
    config_get name "$1" 'name'
    config_get protocol "$1" 'protocol'
    config_get src_ip "$1" 'src_ip'
    config_get src_port "$1" 'src_port'
    config_get dest_port "$1" 'dest_port'
    config_get enabled "$1" 'enabled' '0'

    # Collect allowed_region entries
    config_list_foreach "$1" 'allowed_region' append_allowed_region

    [ "$enabled" = "0" ] && return

    local set_name bad_option bad_value
    if ! filter_set_name "$name"; then
        report_nft_input_error "filter name" "$name" \
            "only letters, digits, spaces, '_', '.' and '-' are allowed, filter skipped"
        return
    fi

    log_and_print "Setting up geo filter for $name" 1

    # Create sets for this filter
    nft_exec add set inet geomate "${set_name}_allowed" { type ipv4_addr\; flags interval\; }
    nft_exec add set inet geomate "${set_name}_blocked" { type ipv4_addr\; flags interval\; }

    # Add allowed and blocked IPs. A list nft rejects (such as a host name that does not
    # resolve) is missing from its set, so it covers no geolocated IPs: they go to the
    # set themselves, here and in the loop harvest
    filter_set_entries "$1" "$name" "$set_name" 1
    add_filter_entries "${set_name}_allowed" "$allowed_entries" allowed || allowed_entries=""
    add_filter_entries "${set_name}_blocked" "$blocked_entries" blocked || blocked_entries=""

    # Process all allowed regions together. The stamp of the geo data file is taken before
    # the file is read (reload_geo)
    local geo_stamp
    geo_stamp=$(geo_file_stamp "${GEOMATE_DATA_DIR}/${name}_geo_data.json")
    if [ -n "$allowed_regions" ]; then
        log_and_print "Processing geo data for $name with allowed regions: $allowed_regions" 2
        process_geo_data "$name" "${set_name}_allowed" "${set_name}_blocked" "$allowed_regions" \
            "$allowed_entries" "$blocked_entries"
    fi
    printf '%s\n' "$geo_stamp" > "${GEOMATE_TMP_DIR}/${set_name}.geo_stamp"

    # A rule option with a character nft must not see leaves the filter without rules,
    # like a value nft rejects
    if ! check_rule_options "$1"; then
        report_nft_input_error "$bad_option of filter $name" "$bad_value" \
            "character not allowed in an nft rule (such as ';', '#' or a line break), filter has no rules" \
            "${set_name}_allowed"
        return
    fi

    # Add rules for allowed and blocked IPs. If nft rejects the Source IP, nft_exec logs
    # it with @<set>_allowed and the filter gets no rules, as before
    local base_rule
    build_base_rule "$protocol" "$src_ip" "$src_port" "$dest_port" || \
        log_and_print "Source IP '$src_ip' of filter $name is not a list of IPv4 entries: passed to nft unchanged" 1
    # A protocol without ports for all devices would also match the replies of the
    # servers: with Strict Mode the filter would drop all traffic of that protocol in the
    # network, without it collect every server the network reaches. Such a filter keeps
    # no rules, as with an older backend
    if [ "$proto_only" -eq 2 ]; then
        report_nft_input_error "protocol of filter $name" "$protocol" \
            "no ports and no device in Source IP would match this protocol for the whole network: set ports or a Source IP, filter has no rules" \
            "${set_name}_allowed"
        return
    fi
    [ "$proto_only" -eq 1 ] && \
        log_and_print "Filter $name has no ports: it applies to all $protocol traffic of its Source IP" 0
    [ "$src_exceptions_only" -eq 1 ] && \
        log_and_print "Source IP of $name has exceptions only: the filter applies to all other devices" 0

    # Add forward rule for allowed IPs with error checking
    local accept_ok=0
    log_and_print "Adding forward rule: $base_rule ip daddr @${set_name}_allowed counter accept" 2
    if nft_exec add rule inet geomate forward "$base_rule" ip daddr @"${set_name}"_allowed counter accept; then
        log_and_print "Successfully added forward rule for allowed IPs in $name" 2
        accept_ok=1
    else
        log_and_print "ERROR: Failed to add forward rule for $name! Check $NFT_ERROR_LOG" 0
    fi
    
    # Only add drop rule if not in monitor mode
    if [ "$operational_mode" != "monitor" ]; then
        log_and_print "Adding drop rule: $base_rule ip daddr @${set_name}_blocked counter drop" 2
        if nft_exec add rule inet geomate forward "$base_rule" ip daddr @"${set_name}"_blocked counter drop; then
            log_and_print "Successfully added drop rule for blocked IPs in $name" 2
        else
            log_and_print "ERROR: Failed to add drop rule for $name! Check $NFT_ERROR_LOG" 0
        fi
    else
        log_and_print "Monitor mode: Not adding drop rule for blocked IPs in $name" 2
    fi

    # Fast geolocation: after the rules for the servers with a verdict, before the strict
    # mode drop
    if [ "$fast_lane_on" = "1" ] && [ "$accept_ok" -eq 1 ]; then
        add_pending_set "$name" "$set_name" "$base_rule"
    fi

    # Strict mode rule - only apply if not in monitor mode
    if [ "$strict_mode" = "1" ] && [ "$operational_mode" != "monitor" ]; then
        log_and_print "Strict mode: Adding default drop rule: $base_rule counter drop" 2
        if nft_exec add rule inet geomate forward "$base_rule" counter drop; then
            log_and_print "Strict mode: Successfully added default drop rule for $name" 2
        else
            log_and_print "ERROR: Strict mode - Failed to add default drop rule for $name!" 0
        fi
    fi

    log_and_print "Geo filter for $name set up successfully" 1
    log_and_print "Added allowed IPs from config: $allowed_entries" 2
    log_and_print "Added blocked IPs: $blocked_entries" 2
}

# Create dynamic sets based on configuration
create_dynamic_set() {
    local name protocol src_ip src_port dest_port enabled
    config_get name "$1" 'name'
    config_get protocol "$1" 'protocol'
    config_get src_ip "$1" 'src_ip'
    config_get src_port "$1" 'src_port'
    config_get dest_port "$1" 'dest_port'
    config_get enabled "$1" 'enabled' '0'

    [ "$enabled" = "0" ] && return

    # setup_geo_filter has reported an invalid name or rule option already
    local set_name bad_option bad_value
    filter_set_name "$name" || return

    log_and_print "Setting up sets for $name" 1

    # Create UI dynamic set in both modes (needed for map display)
    nft_exec add set inet geomate "${set_name}_ui_dynamic" { type ipv4_addr\; flags dynamic,timeout\; timeout 10s\; }

    # Only create main dynamic set in dynamic mode
    if [ "$operational_mode" != "static" ]; then
        # Create existing dynamic set with 1-hour timeout. counter: the kernel counts the
        # packets and bytes of each element from its first packet until it expires
        # (capability set_counters); 'nft list set' prints 'counter packets N bytes M'
        nft_exec add set inet geomate "${set_name}_dynamic" { type ipv4_addr\; flags dynamic,timeout\; timeout 1h\; counter\; }
    fi

    # Create the base rule. setup_geo_filter has logged an unchecked Source IP already
    check_rule_options "$1" || return
    local base_rule rx_rule rx_ok ui_rule_ok=0
    build_base_rule "$protocol" "$src_ip" "$src_port" "$dest_port"
    # setup_geo_filter has reported a protocol without ports for all devices
    [ "$proto_only" -eq 2 ] && return

    # Add rule for the ui dynamic set (always needed) with error checking
    log_and_print "Adding prerouting rule for UI: $base_rule update @${set_name}_ui_dynamic { ip daddr }" 2
    if nft_exec add rule inet geomate prerouting "$base_rule" update @"${set_name}"_ui_dynamic { ip daddr }; then
        log_and_print "Successfully added UI dynamic set rule for $name" 2
        ui_rule_ok=1
    else
        log_and_print "ERROR: Failed to add UI dynamic set rule for $name! Check $NFT_ERROR_LOG" 0
    fi

    # Add rule for the main dynamic set only in dynamic mode
    if [ "$operational_mode" != "static" ]; then
        log_and_print "Adding prerouting rule for dynamic set: $base_rule update @${set_name}_dynamic { ip daddr }" 2
        if nft_exec add rule inet geomate prerouting "$base_rule" update @"${set_name}"_dynamic { ip daddr }; then
            log_and_print "Successfully added main dynamic set rule for $name" 2
        else
            log_and_print "ERROR: Failed to add main dynamic set rule for $name! Check $NFT_ERROR_LOG" 0
        fi
    fi

    # Count the packets each server sends to the filter's devices (capability rx_counters)
    # in _rx, which has the timeout and counters of _dynamic. Only servers the devices
    # sent to in the last 10 s (_ui_dynamic), so traffic from elsewhere cannot fill _rx.
    # Not _dynamic: a lookup of a set with counters counts the packet for the element, so
    # the replies would show up in the counters of the sent packets. Forward chain: in
    # prerouting a reply still has the WAN address as destination, the forward hook sees
    # it after the de-NAT. These rules follow the accept and drop rules of all filters and
    # come before the catch-all accept. Skipped when nft rejected the _ui_dynamic rule: the
    # rx rule has the same match and would only add a second error for the same cause
    if [ "$operational_mode" != "static" ]; then
        if [ "$rx_ok" -eq 0 ]; then
            log_and_print "Filter $name: protocol '$protocol' is an nft expression, packets from its servers are not counted" 1
        elif [ "$ui_rule_ok" -eq 1 ]; then
            nft_exec add set inet geomate "${set_name}_rx" { type ipv4_addr\; flags dynamic,timeout\; timeout 1h\; counter\; }
            log_and_print "Adding forward rule for received packets: $rx_rule ip saddr @${set_name}_ui_dynamic update @${set_name}_rx { ip saddr }" 2
            nft_exec add rule inet geomate forward "$rx_rule" ip saddr @"${set_name}"_ui_dynamic update @"${set_name}"_rx { ip saddr } || \
                log_and_print "ERROR: Failed to add the rule for received packets of $name! Check $NFT_ERROR_LOG" 0
        fi
    fi

    log_and_print "Sets for $name set up successfully" 1
}

# Add the collected sets of other filters sharing this IP list. The first harvest
# then refreshes all active IPs together, before the list's hourly gate closes.
# Arguments: callback section, primary section, IP list path.
list_shared_dynamic_sets() {
    local shared_list name set_name
    [ "$1" != "$2" ] || return 0
    config_get shared_list "$1" 'ip_list'
    [ "$shared_list" = "$3" ] || return 0
    config_get name "$1" 'name'
    filter_set_name "$name" || return 0
    nft list set inet geomate "${set_name}_dynamic" 2>/dev/null
}

# Merge the public IPs of a filter's _dynamic set into its ip_list. Shared by the loop
# (update_dynamic_ips) and the 'harvest' command; the caller holds the sets lock.
# List lines are "IP", or "IP,<unix time>" with ip_expiry_days > 0: then a known IP
# gets the current time once its time is ip_expiry_days * harvest_refresh_per_day
# seconds old, at least an hour and at most a day. New IPs are appended. Sets harvest_added to their number
harvest_dynamic_set() {
    local name ip_list expiry_days set_name elements
    harvest_added=0
    config_get name "$1" 'name'
    config_get ip_list "$1" 'ip_list'
    config_get expiry_days "$1" 'ip_expiry_days' '0'
    [ -n "$ip_list" ] || { log_and_print "Filter $name has no ip_list configured, skipping harvest" 2; return 0; }
    # A filter with an invalid name has no sets (setup_geo_filter)
    filter_set_name "$name" || return 0

    # Only filters that were enabled outside static mode at the last start have this set
    elements=$(nft list set inet geomate "${set_name}_dynamic" 2>/dev/null) || return 0

    log_and_print "Processing dynamic set for $name" 2

    local set_file="${GEOMATE_TMP_DIR}/${set_name}_harvest.txt"
    local public_file="${GEOMATE_TMP_DIR}/${set_name}_public.txt"
    local new_file="${GEOMATE_TMP_DIR}/${set_name}_new.txt"
    local counts_file="${GEOMATE_TMP_DIR}/${set_name}_counts.txt"
    local list_tmp="${GEOMATE_TMP_DIR}/${set_name}_list.tmp"
    local ip old_list="$ip_list" skipped_private=0 updated_count=0
    local now refresh_key refresh_file last_refresh=0 refresh_due=1
    now=$(date +%s)
    # Filters can share an IP list. Gate timestamp-only rewrites by list path, not
    # filter name; staggered per-IP timestamps must not rewrite it every cycle.
    refresh_key=$(printf '%s' "$ip_list" | md5sum)
    refresh_file="${GEOMATE_TMP_DIR}/list_refresh.${refresh_key%% *}"
    read -r last_refresh 2>/dev/null < "$refresh_file"
    case "$last_refresh" in ''|*[!0-9]*) last_refresh=0 ;; esac
    # A minute of slack: a harvest runs some seconds earlier or later in its cycle, and an
    # hour of cycles must not miss the refresh by a second. The stop harvest (harvest_all)
    # is not gated: the stop deletes the set afterwards, so an active IP it leaves would
    # keep its old time until it returns
    if [ "$harvest_refresh_per_day" -eq 0 ] && [ "$last_refresh" -le "$now" ] && \
        [ $((now - last_refresh)) -lt 3540 ]; then
        refresh_due=0
    fi

    {
        printf '%s\n' "$elements"
        config_foreach list_shared_dynamic_sets 'geo_filter' "$1" "$ip_list"
    } | sed -n '/elements = {/,/}/p' | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u > "$set_file"

    : > "$public_file"
    while IFS= read -r ip; do
        if is_valid_public_ip "$ip"; then
            echo "$ip" >> "$public_file"
        else
            skipped_private=$((skipped_private + 1))
            log_and_print "  Skipped private/invalid IP: $ip" 3
        fi
    done < "$set_file"
    [ "$skipped_private" -gt 0 ] && log_and_print "Skipped $skipped_private private/invalid IPs for $name" 2

    if [ ! -s "$public_file" ]; then
        log_and_print "No new IPs in dynamic set for $name" 2
        rm -f "$set_file" "$public_file"
        return 0
    fi

    # One pass over the list: refresh the timestamps of known IPs (expiry enabled),
    # append the new IPs in sorted order, count both
    [ -f "$ip_list" ] || old_list=/dev/null
    awk -F, -v now="$now" -v expiry="$expiry_days" -v per_day="$harvest_refresh_per_day" \
        -v counts="$counts_file" -v new_file="$new_file" -v refresh="$refresh_due" '
        BEGIN { min_age = expiry * per_day; if (min_age < 3600) min_age = 3600; if (min_age > 86400) min_age = 86400 }
        FILENAME == ARGV[1] { harvested[$0] = 1; order[++n] = $0; next }
        $0 == "" { next }
        ($1 in harvested) {
            known[$1] = 1
            # A returning IP near expiry must survive stop/start after the set is
            # removed. Reserve an hour even when the regular refresh gate is shut.
            if (expiry != "0" && ((refresh && now - $2 >= min_age) ||
                now - $2 >= expiry * 86400 - 3600)) { print $1 "," now; updated++; next }
        }
        { print }
        END {
            printf "" > new_file
            for (i = 1; i <= n; i++) {
                if (order[i] in known) continue
                if (expiry != "0") print order[i] "," now
                else print order[i]
                print order[i] > new_file
                added++
            }
            print added + 0, updated + 0 > counts
        }' "$public_file" "$old_list" > "$list_tmp" || {
        log_and_print "Error: failed to merge the dynamic set of $name into $ip_list" 0
        rm -f "$set_file" "$public_file" "$new_file" "$counts_file" "$list_tmp"
        return 0
    }
    read -r harvest_added updated_count < "$counts_file"

    if [ "$harvest_added" -gt 0 ]; then
        log_and_print "New IPs found in dynamic set for $name:" 2
    else
        log_and_print "No new IPs in dynamic set for $name" 2
    fi
    while IFS= read -r ip; do
        log_and_print "  Will add new IP: $ip" 2
    done < "$new_file"

    # Only write to flash if there are changes
    if [ "$harvest_added" -gt 0 ] || [ "$updated_count" -gt 0 ]; then
        if cmp -s "$list_tmp" "$ip_list"; then
            rm -f "$list_tmp"
        elif mv "$list_tmp" "$ip_list"; then
            [ "$updated_count" -eq 0 ] || printf '%s\n' "$now" > "$refresh_file"
            log_and_print "Updated IP list for $name: $harvest_added added, $updated_count timestamps updated" 2
        else
            log_and_print "Error: failed to update IP list $ip_list for $name" 0
            harvest_added=0
        fi
    fi

    rm -f "$set_file" "$public_file" "$new_file" "$counts_file" "$list_tmp"
}

# Loop harvest: merge each _dynamic set into its IP list. New IPs have no coordinates yet,
# and the sets hold every IP of the geo data already, so nothing is added to the sets
# here: new geo data reaches them through reload_geo after the geolocation
update_dynamic_ips() {
    if acquire_sets_lock; then
        config_load 'geomate'
        config_foreach harvest_dynamic_set 'geo_filter'
        release_sets_lock
    fi
}

# Harvest before a stop: merge every _dynamic set into its IP list so a restart loses
# no collected IP. Reads the configuration the sets were built from, so a renamed filter
# still finds its set. Leaves the sets, the geo data and the status file alone
harvest_all() {
    local UCI_CONFIG_DIR="$UCI_CONFIG_DIR"
    [ -f "$BUILT_CONFIG_DIR/geomate" ] && UCI_CONFIG_DIR="$BUILT_CONFIG_DIR"
    # The loop refreshes timestamps at most hourly. A stop refreshes timestamps one hour
    # old per expiry day (at most a day): a timestamp it leaves is far younger than the
    # expiry window, so the cleanup at the next start never drops an IP of the _dynamic
    # set (1 h timeout). It writes a list at most once, or once per filter when filters
    # sharing it differ in expiry: with an expiry of one day at many stops, with longer
    # expiries mostly for IPs that came back since the last refresh
    harvest_refresh_per_day=3600
    acquire_sets_lock || return 1
    config_load 'geomate'
    config_foreach harvest_dynamic_set 'geo_filter'
    release_sets_lock
}

# Write geolocation status to JSON file for UI/CLI consumption
# This is called at start, once per cycle after the trigger and after reload_geo refilled sets
# $1: next_cycle to keep (reload_geo does not reset the loop timer), default now plus
# CHECK_INTERVAL. A per-process file next to its place is renamed, so a reader never
# sees half a file
write_geolocation_status() {
    local status_path="${GEOMATE_RUNTIME_DIR}/geolocation_status.json"
    # On flash next to its target: only a rename within one file system is atomic (run removes leftovers)
    local status_file="${GEOMATE_RUNTIME_DIR}/geolocation_status.json.tmp.$$"
    local current_time
    local next_cycle="$1"
    local last_geolocate=0
    local geolocate_interval="$CHECK_INTERVAL"
    local pending_ips=0
    local last_daily=0
    local geolocation_mode_cfg
    
    current_time=$(date +%s)
    case "$next_cycle" in ''|*[!0-9]*) next_cycle=$((current_time + CHECK_INTERVAL)) ;; esac
    
    # Get config values
    config_load 'geomate'
    local operational_mode_cfg
    config_get operational_mode_cfg global operational_mode 'dynamic'
    config_get geolocation_mode_cfg global geolocation_mode 'frequent'
    
    # Read geolocation timing info (frequent mode)
    [ -f "${GEOMATE_RUNTIME_DIR}/last_geolocate_run" ] && last_geolocate=$(cat "${GEOMATE_RUNTIME_DIR}/last_geolocate_run")
    [ -f "${GEOMATE_RUNTIME_DIR}/last_geolocate_run.interval" ] && geolocate_interval=$(cat "${GEOMATE_RUNTIME_DIR}/last_geolocate_run.interval")
    case "$geolocate_interval" in ''|*[!0-9]*) geolocate_interval="$CHECK_INTERVAL" ;; esac
    [ "$geolocate_interval" -ge "$CHECK_INTERVAL" ] || geolocate_interval="$CHECK_INTERVAL"
    [ "$geolocate_interval" -le $((CHECK_INTERVAL * 2)) ] || geolocate_interval=$((CHECK_INTERVAL * 2))
    [ -f "${GEOMATE_RUNTIME_DIR}/new_ips.txt" ] && pending_ips=$(wc -l < "${GEOMATE_RUNTIME_DIR}/new_ips.txt" 2>/dev/null || echo 0)
    
    # Read daily geolocation timing
    [ -f "${GEOMATE_RUNTIME_DIR}/last_geolocate_run.daily" ] && last_daily=$(cat "${GEOMATE_RUNTIME_DIR}/last_geolocate_run.daily")
    
    # Start JSON
    printf '{\n' > "$status_file"
    printf '  "timestamp": %s,\n' "$current_time" >> "$status_file"
    printf '  "next_cycle": %s,\n' "$next_cycle" >> "$status_file"
    printf '  "cycle_interval": %s,\n' "${CHECK_INTERVAL:-1800}" >> "$status_file"
    printf '  "operational_mode": "%s",\n' "$operational_mode_cfg" >> "$status_file"
    printf '  "geolocation_mode": "%s",\n' "$geolocation_mode_cfg" >> "$status_file"
    
    # Geolocation info (frequent)
    printf '  "geolocation": {\n' >> "$status_file"
    printf '    "last_run": %s,\n' "$last_geolocate" >> "$status_file"
    printf '    "interval": %s,\n' "$geolocate_interval" >> "$status_file"
    printf '    "next_run": %s,\n' "$((last_geolocate + geolocate_interval))" >> "$status_file"
    printf '    "pending_ips": %s\n' "$pending_ips" >> "$status_file"
    printf '  },\n' >> "$status_file"
    
    # Daily geolocation info
    printf '  "geolocation_daily": {\n' >> "$status_file"
    printf '    "last_run": %s,\n' "$last_daily" >> "$status_file"
    printf '    "interval": 86400,\n' >> "$status_file"
    printf '    "next_run": %s\n' "$((last_daily + 86400))" >> "$status_file"
    printf '  },\n' >> "$status_file"
    
    # Collect filter stats
    printf '  "filters": {\n' >> "$status_file"
    
    local first_filter=1
    collect_filter_stats() {
        local name ip_list geo_data_file
        local total_ips=0 geolocated_ips=0
        
        config_get name "$1" 'name'
        config_get ip_list "$1" 'ip_list'
        geo_data_file="${GEOMATE_DATA_DIR}/${name}_geo_data.json"
        
        # Count IPs in list file
        [ -f "$ip_list" ] && total_ips=$(wc -l < "$ip_list" 2>/dev/null || echo 0)
        
        # Count geolocated IPs (lines in geo_data.json)
        [ -f "$geo_data_file" ] && geolocated_ips=$(wc -l < "$geo_data_file" 2>/dev/null || echo 0)
        
        # Add comma before all but first filter
        if [ "$first_filter" = "1" ]; then
            first_filter=0
        else
            printf ',\n' >> "$status_file"
        fi
        
        # Escape filter name for JSON (replace quotes)
        local escaped_name
        escaped_name=$(echo "$name" | sed 's/"/\\"/g')
        
        printf '    "%s": {\n' "$escaped_name" >> "$status_file"
        printf '      "total_ips": %s,\n' "$total_ips" >> "$status_file"
        printf '      "geolocated": %s\n' "$geolocated_ips" >> "$status_file"
        printf '    }' >> "$status_file"
    }
    
    config_load 'geomate'
    config_foreach collect_filter_stats 'geo_filter'
    
    printf '\n  }\n' >> "$status_file"
    printf '}\n' >> "$status_file"
    
    if ! mv "$status_file" "$status_path"; then
        log_and_print "Error: failed to write $status_path" 0
        return 1
    fi
    log_and_print "Geolocation status updated: $status_path" 2
}

# Helper function to collect allowed_ip entries
append_allowed_ip() {
    allowed_ips="${allowed_ips}${1},"
}

# Helper function to collect blocked_ip entries
append_blocked_ip() {
    blocked_ips="${blocked_ips}${1},"
}

# Split the geolocated IPs of a filter by its regions (Haversine, R = 6371000 m).
# Shared by the start, the loop harvest and the live reload.
# $1 = geo data file, $2 = regions ("circle:lat:lon:radius_m ..."), $3 and $4 = element
# lists of allowed_ip and of blocked_ip plus blocked_ips (filter_set_entries). An
# in-region IP inside an entry of $3 is left out of the allowed IPs: the entry matches it
# already, and the sets reject overlaps. Any other IP inside an entry of $4 is left out
# of both lists: the entry in the blocked set drops it, also inside a region, because
# the accept rule of the allowed set comes first. So allowed_ip wins over blocked_ip,
# and blocked_ip over the regions
# PERFORMANCE OPTIMIZATION: Process ALL IPs in a SINGLE awk process
# Instead of spawning a new awk process for each IP (11000+ processes),
# we do everything in one pass: parse regions, calculate haversine, categorize IPs
# Output format: First line = comma-separated allowed IPs, Second line = comma-separated blocked IPs,
# third line = the numbers of IPs left out inside allowed and inside blocked entries
# $5 (optional) = the filter's answers of the fast geolocation ($FAST_DIR/answers). Those
# of the two files that exist are read, the geo data file first: an IP counts once, with
# the coordinates of its first line
split_geo_data() {
    local geo_file="$1" answers_file="$5"
    [ -f "$geo_file" ] || { geo_file="$answers_file"; answers_file=""; }
    [ -f "$answers_file" ] || answers_file=""
    jq -r '. | [.query, .lat, .lon] | @tsv' "$geo_file" ${answers_file:+"$answers_file"} 2>/dev/null | \
        awk -v regions="$2" -v allowed_cover="$3" -v blocked_cover="$4" "$AWK_IPV4_ENTRY"'
        # Load element list "list": its addresses as keys of ips[], its prefixes and ranges
        # into lo[] and hi[]. Returns the number of prefixes and ranges
        function load_cover(list, ips, lo, hi,    t, n, i, k, kind) {
            n = split(list, t, ",")
            for (i = 1; i <= n; i++) {
                kind = parse_entry(t[i])
                if (kind == 1) ips[t[i]] = 1
                else if (kind == 2) { k++; lo[k] = e_lo; hi[k] = e_hi }
            }
            return k + 0
        }
        # One lookup for the addresses, a scan over the n prefixes and ranges
        function covered(ip, ips, n, lo, hi,    x, i) {
            if (ip in ips) return 1
            if (!n) return 0
            x = ip2n(ip)
            for (i = 1; i <= n; i++) if (x >= lo[i] && x <= hi[i]) return 1
            return 0
        }
        function haversine(lat1, lon1, lat2, lon2) {
            # Convert degrees to radians
            lat1 = lat1 * 3.14159265359 / 180
            lon1 = lon1 * 3.14159265359 / 180
            lat2 = lat2 * 3.14159265359 / 180
            lon2 = lon2 * 3.14159265359 / 180
            
            dlat = lat2 - lat1
            dlon = lon2 - lon1
            
            a = sin(dlat/2)^2 + cos(lat1) * cos(lat2) * sin(dlon/2)^2
            c = 2 * atan2(sqrt(a), sqrt(1-a))
            return 6371000 * c  # Earth radius in meters
        }
        BEGIN {
            FS = "\t"
            allowed_list = ""
            blocked_list = ""
            # Parse all regions (format: "circle:lat:lon:radius circle:lat:lon:radius ...")
            n_regions = split(regions, region_arr, " ")
            for (i = 1; i <= n_regions; i++) {
                n_parts = split(region_arr[i], parts, ":")
                if (parts[1] == "circle" && n_parts >= 4) {
                    region_type[i] = "circle"
                    region_lat[i] = parts[2] + 0  # Force numeric
                    region_lon[i] = parts[3] + 0
                    region_radius[i] = parts[4] + 0
                }
            }
            split("", acover_ip); split("", bcover_ip)
            n_acover = load_cover(allowed_cover, acover_ip, acover_lo, acover_hi)
            n_bcover = load_cover(blocked_cover, bcover_ip, bcover_lo, bcover_hi)
        }
        {
            ip = $1
            lat = $2 + 0  # Force numeric
            lon = $3 + 0
            
            # Skip invalid entries
            if (ip == "" || $2 == "" || $3 == "") next
            # The first line of an IP counts (geo data file before the fast answers)
            if (ip in seen) next
            seen[ip] = 1
            
            # Check if IP is within ANY allowed region
            allowed = 0
            for (i = 1; i <= n_regions; i++) {
                if (region_type[i] == "circle") {
                    dist = haversine(lat, lon, region_lat[i], region_lon[i])
                    if (dist <= region_radius[i]) {
                        allowed = 1
                        break
                    }
                }
            }
            
            # Append to appropriate list. In a region an allowed entry wins over a
            # blocked entry, and a blocked entry over the region
            if (allowed) {
                if (allowed_cover != "" && covered(ip, acover_ip, n_acover, acover_lo, acover_hi)) { left_allowed++; next }
                if (blocked_cover != "" && covered(ip, bcover_ip, n_bcover, bcover_lo, bcover_hi)) { left_blocked++; next }
                if (allowed_list != "") allowed_list = allowed_list ","
                allowed_list = allowed_list ip
            } else {
                if (blocked_cover != "" && covered(ip, bcover_ip, n_bcover, bcover_lo, bcover_hi)) { left_blocked++; next }
                if (blocked_list != "") blocked_list = blocked_list ","
                blocked_list = blocked_list ip
            }
        }
        END {
            # Output three lines: allowed IPs, blocked IPs, the numbers left out
            print allowed_list
            print blocked_list
            print left_allowed + 0, left_blocked + 0
        }'
}

# Process geo data from the JSON file
# $1: name, $2: allowed set, $3: blocked set, $4: allowed regions, $5 and $6: element
# lists of allowed_ip and of blocked_ip plus blocked_ips (filter_set_entries)
process_geo_data() {
    local name="$1"
    local allowed_set="$2"
    local blocked_set="$3"
    local allowed_regions="$4"
    local geo_data_file="${GEOMATE_DATA_DIR}/${name}_geo_data.json"
    local answers_file="${FAST_DIR}/answers/${name}.json"

    [ ! -f "$geo_data_file" ] && [ ! -f "$answers_file" ] && { log_and_print "Geo data file not found: $geo_data_file" 0; return; }
    [ -z "$allowed_regions" ] && { log_and_print "No allowed regions specified for $name" 0; return; }

    log_and_print "Processing geo data for $name with allowed regions: $allowed_regions" 2

    local result
    result=$(split_geo_data "$geo_data_file" "$allowed_regions" "$5" "$6" "$answers_file")

    # Parse the result: allowed IPs, blocked IPs, the numbers left out
    local allowed_ips blocked_ips left_out
    allowed_ips=$(echo "$result" | sed -n '1p')
    blocked_ips=$(echo "$result" | sed -n '2p')
    left_out=$(echo "$result" | sed -n '3p')

    # Count IPs for logging
    local allowed_count=0 blocked_count=0
    [ -n "$allowed_ips" ] && allowed_count=$(echo "$allowed_ips" | tr ',' '\n' | wc -l)
    [ -n "$blocked_ips" ] && blocked_count=$(echo "$blocked_ips" | tr ',' '\n' | wc -l)
    log_and_print "Geo processing for $name: $allowed_count allowed, $blocked_count blocked IPs" 1
    [ "${left_out:-0 0}" = "0 0" ] || \
        log_and_print "Geo processing for $name: left out ${left_out% *} IPs inside allowed_ip entries, ${left_out#* } IPs inside blocked_ip and blocked_ips entries" 2

    # Load both sets with one nft call. A call per 1000 IPs would read the interval
    # elements that are in the table already again each time
    local batch="${GEOMATE_TMP_DIR}/start_sets.nft"
    [ -n "$allowed_ips" ] && log_and_print "Adding IPs to $allowed_set, total IPs: $allowed_count" 2
    [ -n "$blocked_ips" ] && log_and_print "Adding IPs to $blocked_set, total IPs: $blocked_count" 2
    {
        print_set_elements "$allowed_set" "$allowed_ips"
        print_set_elements "$blocked_set" "$blocked_ips"
    } > "$batch"
    if [ -s "$batch" ]; then
        nft -f "$batch" 2>/dev/null || add_set_lines "$batch"
    fi
    rm -f "$batch"

    log_and_print "Finished processing geo data for $name" 2
}

# Print 'add element' commands for a comma-separated IP list, 1000 IPs per command
print_set_elements() {
    [ -n "$2" ] || return 0
    printf '%s\n' "$2" | tr ',' '\n' | awk -v set="$1" '
        { printf "%s%s", (n++ % 1000 ? "," : "add element inet geomate " set " { "), $0 }
        n % 1000 == 0 { print " }" }
        END { if (n % 1000) print " }" }'
}

# Run the 'add element' commands of file $1 (print_set_elements) with one nft call per
# line, after nft rejected them as one batch. A batch is all or nothing, a single call
# leaves out only its own 1000 IPs. Each rejected line is logged and added to
# $NFT_ERROR_LOG with the set reference that marks the filter in the status
add_set_lines() {
    local first last total line set_name error_output nl='
'
    # Each command with the positions of its IPs among those of its set
    awk 'NR == FNR { total[$5] += split($0, ip, ","); next }
        { n = split($0, ip, ","); print seen[$5] + 1, seen[$5] + n, total[$5], $0; seen[$5] += n }' "$1" "$1" | \
    while read -r first last total line; do
        error_output=$(nft "$line" 2>&1) && continue
        set_name="${line#add element inet geomate }"
        set_name="${set_name%% *}"
        log_and_print "ERROR: Failed to add IPs (chunk $first-$last) to set $set_name: $error_output" 0
        # First line only: nft repeats the whole command after it. The set
        # reference marks the filter in the status like an nft_exec error
        printf '[%s] nft add element inet geomate %s { IPs %s-%s of %s } -> Error: %s (@%s)\n' \
            "$(date '+%Y-%m-%d %H:%M:%S')" "$set_name" "$first" "$last" "$total" \
            "${error_output%%"$nl"*}" "$set_name" >> "$NFT_ERROR_LOG"
    done
}

# config_foreach callback of reload_regions and reload_geo: for a changed, enabled filter
# append the commands that refill its _allowed and _blocked sets to $reload_batch, with the
# same content as at start (allowed_ip, blocked_ip and blocked_ips, geolocated IPs split by
# region), a log line to ${reload_batch}.log and the stamp of its geo data file, taken
# before the file is read, to ${reload_batch}.stamps (save_reload_stamps).
# $reload_label starts the log line, $reload_report is filter_set_entries' $4
reload_filter_sets() {
    local name enabled set_name result geo_data_file answers_file allowed_entries blocked_entries
    local allowed_regions="" geo_allowed="" geo_blocked=""
    local allowed_count=0 blocked_count=0

    case "$reload_sections" in *" $1 "*) ;; *) return 0 ;; esac
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0

    config_get name "$1" 'name'
    config_list_foreach "$1" 'allowed_region' append_allowed_region
    # The start skipped a filter with an invalid name and wrote an nft error, after which
    # reload_regions restarts instead of getting here
    filter_set_name "$name" || return 0
    filter_set_entries "$1" "$name" "$set_name" "${reload_report:-1}"
    geo_data_file="${GEOMATE_DATA_DIR}/${name}_geo_data.json"
    printf '%s %s\n' "${set_name}.geo_stamp" "$(geo_file_stamp "$geo_data_file")" >> "${reload_batch}.stamps"

    answers_file="${FAST_DIR}/answers/${name}.json"
    if [ -n "$allowed_regions" ] && { [ -f "$geo_data_file" ] || [ -f "$answers_file" ]; }; then
        result=$(split_geo_data "$geo_data_file" "$allowed_regions" "$allowed_entries" "$blocked_entries" "$answers_file")
        geo_allowed=$(echo "$result" | sed -n '1p')
        geo_blocked=$(echo "$result" | sed -n '2p')
    fi
    [ -n "$geo_allowed" ] && allowed_count=$(echo "$geo_allowed" | tr ',' '\n' | wc -l)
    [ -n "$geo_blocked" ] && blocked_count=$(echo "$geo_blocked" | tr ',' '\n' | wc -l)

    {
        printf 'flush set inet geomate %s\n' "${set_name}_allowed" "${set_name}_blocked"
        [ -n "$allowed_entries" ] && printf 'add element inet geomate %s { %s }\n' "${set_name}_allowed" "$allowed_entries"
        [ -n "$blocked_entries" ] && printf 'add element inet geomate %s { %s }\n' "${set_name}_blocked" "$blocked_entries"
        print_set_elements "${set_name}_allowed" "$geo_allowed"
        print_set_elements "${set_name}_blocked" "$geo_blocked"
    } >> "$reload_batch"
    echo "${reload_label:-Live reload} of $name: $allowed_count allowed, $blocked_count blocked geolocated IPs" >> "${reload_batch}.log"
}

# Write the geo data stamps that reload_filter_sets noted, once their batch is applied
save_reload_stamps() {
    local line
    [ -f "${reload_batch}.stamps" ] || return 0
    while IFS= read -r line; do
        printf '%s\n' "${line#* }" > "${GEOMATE_TMP_DIR}/${line%% *}"
    done < "${reload_batch}.stamps"
}

# Identity of geo data file $1 for reload_geo: its 'ls' line with inode, size and
# modification time, or 'none' when the file is missing. geolocate.sh replaces the file
# with mv, so a rewrite changes the line. A BusyBox ls without --full-time shows the time
# in minutes only; inode and size still differ
geo_file_stamp() {
    ls -lin --full-time "$1" 2>/dev/null || ls -lin "$1" 2>/dev/null || echo none
}

# Print configuration file $1 without its 'list allowed_region', 'list allowed_ip' and
# 'list blocked_ip' lines
strip_reloadable_lists() {
    sed '/^[[:space:]]*list[[:space:]][[:space:]]*\(allowed_region\|allowed_ip\|blocked_ip\)[[:space:]]/d' "$1"
}

# config_foreach callback: print the set name prefix of an enabled filter
print_enabled_set_name() {
    local name enabled set_name
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0
    config_get name "$1" 'name'
    filter_set_name "$name" || return 0
    echo "$set_name"
}

# Live reload (reload_service): when only allowed_region, allowed_ip or blocked_ip lists
# changed since the configuration copy of the last start, refill the _allowed and
# _blocked sets of the changed, enabled filters in one nft transaction. Rules, counters,
# _dynamic and _ui_dynamic stay, so the collected IPs and the harvest timer survive. The
# caller removes the work directory. Returns 1 when the service has to be restarted
# instead
reload_regions() {
    local work="${GEOMATE_TMP_DIR}/reload" changed line
    local UCI_CONFIG_DIR="$UCI_CONFIG_DIR"
    reload_batch="${work}/batch.nft"
    reload_sections=""

    if [ ! -f "$BUILT_CONFIG_DIR/geomate" ] || [ -f /tmp/geomate_loading ]; then
        log_and_print "Live reload: no finished start to compare with, restarting" 1
        return 1
    fi
    if ! nft list chain inet geomate prerouting >/dev/null 2>&1; then
        log_and_print "Live reload: table inet geomate is missing, restarting" 1
        return 1
    fi
    if [ -s "$NFT_ERROR_LOG" ]; then
        log_and_print "Live reload: the last start had nft errors, restarting" 1
        return 1
    fi
    rm -rf "$work"
    if ! copy_config "$work/config" || ! show_config "$work/config" > "$work/new.txt" || \
        ! show_config "$BUILT_CONFIG_DIR" > "$work/old.txt"; then
        log_and_print "Error: failed to read the configuration" 0
        return 1
    fi
    # show_config applies the current pending changes to both copies, but the sets
    # were built with those of the start
    if ! cmp -s "$work/config/pending" "$BUILT_CONFIG_DIR/pending"; then
        log_and_print "Live reload: pending uci changes differ from the last start, restarting" 1
        return 1
    fi
    # uci show prints a one-element list like an option, but the sets read only lists.
    # Both copies come from the same uci writer, so any file change besides 'list
    # allowed_region', 'list allowed_ip' and 'list blocked_ip' lines (such as an option
    # turned into a list) needs a restart
    strip_reloadable_lists "$BUILT_CONFIG_DIR/geomate" > "$work/old.conf"
    strip_reloadable_lists "$work/config/geomate" > "$work/new.conf"
    if ! cmp -s "$work/old.conf" "$work/new.conf"; then
        log_and_print "Live reload: configuration lines other than allowed_region, allowed_ip and blocked_ip lists changed, restarting" 1
        return 1
    fi

    # Lines that differ between the copy of the last start and the current configuration
    changed=$(awk 'FILENAME == ARGV[1] { old[$0] = 1; next }
        ($0 in old) { delete old[$0]; next }
        { print }
        END { for (line in old) print line }' "$work/old.txt" "$work/new.txt")
    if [ -z "$changed" ]; then
        log_and_print "Live reload: configuration unchanged" 1
        return 0
    fi

    # Section IDs of the changed allowed_region, allowed_ip and blocked_ip lists; any
    # other change needs a restart
    reload_sections=$(printf '%s\n' "$changed" | awk '
        { key = substr($0, 1, index($0, "=") - 1) }
        key !~ /^geomate\.[A-Za-z0-9_]+\.(allowed_region|allowed_ip|blocked_ip)$/ { bad = 1; exit }
        { split(key, part, "."); if (!(part[2] in seen)) { seen[part[2]] = 1; printf " %s", part[2] } }
        END { if (bad) exit 1; print " " }') || {
        log_and_print "Live reload: options other than allowed_region, allowed_ip and blocked_ip changed, restarting" 1
        return 1
    }

    # Read the copy, so the sets and the next comparison see the same configuration
    UCI_CONFIG_DIR="$work/config"
    config_load 'geomate'
    # Filters whose names give the same set name share their sets at start
    if [ -n "$(config_foreach print_enabled_set_name 'geo_filter' | sort | uniq -d)" ]; then
        log_and_print "Live reload: enabled filters share a set name, restarting" 1
        return 1
    fi

    : > "$reload_batch"
    : > "${reload_batch}.log"
    : > "${reload_batch}.stamps"
    config_foreach reload_filter_sets 'geo_filter'

    if [ -s "$reload_batch" ]; then
        if ! nft -f "$reload_batch" 2> "${reload_batch}.err"; then
            log_and_print "Error: live reload failed, restarting: $(head -n 1 "${reload_batch}.err" | cut -c 1-200)" 0
            return 1
        fi
        while IFS= read -r line; do
            log_and_print "$line" 1
        done < "${reload_batch}.log"
        save_reload_stamps
    else
        log_and_print "Live reload: only regions, allowed or blocked IPs of disabled filters changed" 1
    fi

    mv "$work/config/geomate" "$BUILT_CONFIG_DIR/geomate"
}

# Return 0 while the run loop of the service lives: the PID in $PID_FILE runs 'geomate.sh run'
service_instance_alive() {
    local pid cmdline
    read -r pid 2>/dev/null < "$PID_FILE"
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    # Each argument ends with a NUL, so the converted cmdline ends with a space
    cmdline=$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline") || return 1
    case "$cmdline" in *geomate.sh\ run\ *) return 0 ;; esac
    return 1
}

# config_foreach callback of reload_geo: note the section of an enabled filter (only the
# names in $reload_names, "|name|name|", when set) whose geo data file differs from the
# stamp of its last set build in $reload_sections. A filter without regions holds no
# geolocated IPs: only its stamp is renewed
select_changed_geo() {
    local name enabled set_name stamp allowed_regions=""
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0
    config_get name "$1" 'name'
    if [ -n "$reload_names" ]; then
        case "$reload_names" in *"|$name|"*) ;; *) return 0 ;; esac
    fi
    filter_set_name "$name" || return 0
    stamp=$(geo_file_stamp "${GEOMATE_DATA_DIR}/${name}_geo_data.json")
    [ "$stamp" = "$(cat "${GEOMATE_TMP_DIR}/${set_name}.geo_stamp" 2>/dev/null)" ] && return 0
    config_list_foreach "$1" 'allowed_region' append_allowed_region
    if [ -z "$allowed_regions" ]; then
        printf '%s\n' "$stamp" > "${GEOMATE_TMP_DIR}/${set_name}.geo_stamp"
        geo_reloaded=1  # its count in the status file changed
        return 0
    fi
    reload_sections="${reload_sections}$1 "
}

# Gates of a set update in place (reload_geo, fast geolocation), which needs sets that
# match the configuration copy of the last start. Returns 1 with the reason in
# $gate_reason. $1 = pending: the pending uci changes are those of the start; check it
# before config_load, which applies them to the copy too. $1 = sets, after config_load of
# the copy: the start had no nft errors, and no two enabled filters share their sets
set_update_gate() {
    case "$1" in
        pending)
            if [ -f "$UCI_PENDING_CHANGES" ]; then
                cmp -s "$UCI_PENDING_CHANGES" "$BUILT_CONFIG_DIR/pending"
            else
                [ ! -s "$BUILT_CONFIG_DIR/pending" ]
            fi && return 0
            gate_reason="pending uci changes differ from the last start"
            ;;
        sets)
            if [ -s "$NFT_ERROR_LOG" ]; then
                gate_reason="the last start had nft errors"
            elif [ -n "$(config_foreach print_enabled_set_name 'geo_filter' | sort | uniq -d)" ]; then
                gate_reason="enabled filters share a set name"
            else
                return 0
            fi
            ;;
    esac
    return 1
}

# Body of reload_geo under the sets lock. Reads the configuration copy of the last start,
# so the sets match the running rules, like the live reload does
reload_geo_locked() {
    local UCI_CONFIG_DIR="$BUILT_CONFIG_DIR" reload_names="" name line
    for name in "$@"; do reload_names="${reload_names:-|}${name}|"; done
    reload_batch="${work}/batch.nft"
    reload_sections=" "
    reload_label="Geo data reload"
    reload_report=0  # the start has reported skipped and merged entries already

    rm -rf "$work"
    mkdir -p "$work" || { log_and_print "Error: failed to create $work" 0; return 1; }
    : > "$reload_batch"
    : > "${reload_batch}.log"
    : > "${reload_batch}.stamps"

    # config_load applies pending UCI deltas to the saved file too. Check them
    # before selecting filters or renewing a stamp from a different configuration.
    set_update_gate pending || {
        log_and_print "Geo data reload: $gate_reason, restarting" 1
        return 1
    }

    config_load 'geomate'
    config_foreach select_changed_geo 'geo_filter'
    if [ "$reload_sections" = " " ]; then
        log_and_print "Geo data reload: the sets hold the current geo data" 1
        return 0
    fi

    # The gates of the live reload (reload_regions): after nft errors at start a filter
    # may lack its sets or entries, and the shared sets of two filters whose names differ
    # only in spaces and underscores cannot be refilled per filter.
    set_update_gate sets || {
        log_and_print "Geo data reload: $gate_reason, restarting" 1
        return 1
    }

    config_foreach reload_filter_sets 'geo_filter'
    # The sets of a start that began meanwhile must not get the split of the old copy
    reload_geo_superseded && return 0
    if ! nft -f "$reload_batch" 2> "${reload_batch}.err"; then
        # A stop that began right after the check has deleted the table
        reload_geo_superseded && return 0
        log_and_print "Error: geo data reload failed, restarting: $(head -n 1 "${reload_batch}.err" | cut -c 1-200)" 0
        return 1
    fi
    while IFS= read -r line; do
        log_and_print "$line" 1
    done < "${reload_batch}.log"
    save_reload_stamps
    geo_reloaded=1
}

# reload_geo [filter name...]: apply new geo data without a restart. Refills the _allowed
# and _blocked sets of each enabled filter (of the given names only, when there are any)
# whose geo data file changed since its sets were built (start, live reload, reload_geo),
# in one nft transaction with the same content as a start. Rules, counters, _dynamic,
# _ui_dynamic and the loop timer stay. Idempotent: an unchanged file is skipped, so a
# second call or a start that read the new file already does nothing. Sets geo_reloaded
# to 1 when it refilled sets or renewed the stamp of a filter without regions.
# Returns 0 when the sets hold the current geo data, or Geomate is not running or was
# stopped or restarted meanwhile (a start reads the files); 1 when Geomate has to be
# restarted instead
reload_geo() {
    local work="${GEOMATE_TMP_DIR}/reload_geo" waited=0 rv loop_pid=""
    geo_reloaded=0

    # A start in progress may have read the old file: wait until it has finished
    while [ -f "$LOADING_FLAG" ]; do
        if [ "$waited" -ge 60 ]; then
            log_and_print "Geo data reload: the start has not finished after 60 s, restarting" 1
            return 1
        fi
        [ "$waited" -eq 0 ] && log_and_print "Geo data reload: waiting for the start to finish" 1
        sleep 1
        waited=$((waited + 1))
    done
    read -r loop_pid 2>/dev/null < "$PID_FILE"
    reload_geo_gates || return "$gate_status"

    acquire_sets_lock || return 1
    # Stop and start take no sets lock: check again what may have changed during the wait
    if reload_geo_superseded; then
        rv=0
    elif reload_geo_gates; then
        reload_geo_locked "$@"
        rv=$?
    else
        rv="$gate_status"
    fi
    rm -rf "$work"
    release_sets_lock
    return "$rv"
}

# Gates of reload_geo, checked before and again after the wait for the sets lock. Returns 1
# when reload_geo has to end, with its status in $gate_status: 1 when Geomate has to be
# restarted, 0 when it is not running, stopping or starting (a start reads the geo data)
reload_geo_gates() {
    gate_status=0
    if ! nft list chain inet geomate prerouting >/dev/null 2>&1; then
        if ! service_instance_alive; then
            log_and_print "Geo data reload: Geomate is not running, its next start reads the geo data" 1
        elif ! reload_geo_stopping; then
            log_and_print "Geo data reload: table inet geomate is missing, restarting" 1
            gate_status=1
        fi
        return 1
    fi
    if [ ! -f "$BUILT_CONFIG_DIR/geomate" ]; then
        reload_geo_stopping && return 1
        log_and_print "Geo data reload: no configuration copy of the last start, restarting" 1
        gate_status=1
        return 1
    fi
}

# Return 0, and log it, when the run loop that lives now ($loop_pid) is gone or replaced a
# second later, or has set the loading flag of its start by then. A stop removes the
# configuration copy and the table before procd ends the loop, and the loop of a start
# lives before it sets the flag: without the wait, a reload_geo in between would restart
# a service being stopped or started
reload_geo_stopping() {
    local pid=""
    service_instance_alive || return 1
    sleep 1
    read -r pid 2>/dev/null < "$PID_FILE"
    [ "$pid" != "$loop_pid" ] || [ -f "$LOADING_FLAG" ] || ! service_instance_alive || return 1
    log_and_print "Geo data reload: Geomate was stopped or restarted meanwhile, a start reads the geo data" 1
}

# Return 0, and log it, when Geomate was stopped or started since reload_geo noted the PID
# of its run loop ($loop_pid) and found the configuration copy of the last start. A stop
# and a start remove that copy first, a start writes a new PID and reads the geo data itself
reload_geo_superseded() {
    local pid=""
    read -r pid 2>/dev/null < "$PID_FILE"
    [ "$pid" != "$loop_pid" ] || [ -f "$LOADING_FLAG" ] || [ ! -f "$BUILT_CONFIG_DIR/geomate" ] || return 1
    log_and_print "Geo data reload: Geomate was stopped or restarted meanwhile, a start reads the geo data" 1
}

# reload_geo, then write the status file when it refilled sets (geo data counts), keeping
# the next cycle of the run loop. Returns the status of reload_geo
run_reload_geo() {
    local rv next_cycle
    reload_geo "$@"
    rv=$?
    if [ "$geo_reloaded" = "1" ]; then
        # Regionless filters also changed coordinates, even without a set refill.
        rm -f "$IP_CACHE_FILE"
        # Under the loop's trigger the status file still names the cycle that is running
        next_cycle="$GEOMATE_NEXT_CYCLE"
        [ -n "$next_cycle" ] || next_cycle=$(sed -n 's/^  "next_cycle": \([0-9][0-9]*\),$/\1/p' \
            "${GEOMATE_RUNTIME_DIR}/geolocation_status.json" 2>/dev/null)
        write_geolocation_status "$next_cycle"
    fi
    return "$rv"
}

# Restart Geomate from its run loop. procd since 2026-10-18 kills every process of the
# service's cgroup when the run loop exits: a restart started inside the service would kill
# itself after stop had deleted the table, and leave Geomate stopped. rpcd runs the init
# script as its own child, outside that cgroup. Without rpcd's rc object leave the current
# rules intact and report failure.
# The loop dies with the stop
restart_service() {
    local rv
    if ubus list rc >/dev/null 2>&1; then
        log_and_print "Restarting Geomate through rpcd" 1
        ubus -t 120 call rc init '{"name":"geomate","action":"restart"}' >/dev/null 2>&1
        rv=$?
        [ "$rv" -eq 0 ] || log_and_print "Error: restart through rpcd failed (ubus status $rv)" 0
        return "$rv"
    else
        log_and_print "Error: cannot restart safely without rpcd rc" 0
        return 1
    fi
}

# Daily IP expiry of the run loop. Geomate can run for weeks without a start, which was the
# only place where ip_expiry_days took effect. Runs when the last pass is a day old or the
# daily update of the trigger is due, so that update, which looks up only the listed IPs,
# drops the expired IPs from the geo data, and reload_geo from the sets
expire_ips_if_due() {
    local now last_daily=0
    now=$(date +%s)
    read -r last_daily 2>/dev/null < "${GEOMATE_RUNTIME_DIR}/last_geolocate_run.daily"
    case "$last_daily" in ''|*[!0-9]*) last_daily=0 ;; esac
    [ $((now - ${last_expiry_time:-0})) -ge 86400 ] || [ $((now - last_daily)) -ge 86400 ] || return 0
    acquire_sets_lock || return 0
    cleanup_all_expired_ips
    release_sets_lock
    last_expiry_time="$now"
}

# Verify the nftables rules to ensure they are set up correctly
verify_nftables_rules() {
    log_and_print "Verifying nftables rules..." 1
    
    # Without the set elements: the checks below read only rules and set headers
    local table_output=$(nft -t list table inet geomate)
    log_and_print "Full table output:" 2
    echo "$table_output"
    
    # Count actual rules (not just chain definitions)
    local prerouting_rule_count=$(echo "$table_output" | sed -n '/chain prerouting {/,/}/p' | grep -c 'update\|counter\|accept\|drop' || echo "0")
    local forward_rule_count=$(echo "$table_output" | sed -n '/chain forward {/,/}/p' | grep -c 'update\|counter\|accept\|drop' || echo "0")
    
    log_and_print "Rule count analysis:" 1
    log_and_print "  Prerouting chain: $prerouting_rule_count rules" 1
    log_and_print "  Forward chain: $forward_rule_count rules" 1
    
    # Critical warnings if chains are empty
    if [ "$prerouting_rule_count" -eq 0 ]; then
        log_and_print "WARNING: No rules in prerouting chain! IP collection will NOT work!" 0
        log_and_print "This usually means there was an error creating the nft rules." 0
        log_and_print "Check $NFT_ERROR_LOG for details." 0
    else
        log_and_print "✓ Prerouting chain has rules - IP collection should work" 1
    fi
    
    if [ "$forward_rule_count" -eq 0 ] && [ "$operational_mode" != "monitor" ]; then
        log_and_print "WARNING: No rules in forward chain! Filtering will NOT work!" 0
        log_and_print "This usually means there was an error creating the nft rules." 0
        log_and_print "Check $NFT_ERROR_LOG for details." 0
    else
        if [ "$operational_mode" = "monitor" ]; then
            log_and_print "Monitor mode: Forward chain rules not required" 1
        else
            log_and_print "✓ Forward chain has rules - filtering should work" 1
        fi
    fi
    
    # Show the actual rules in prerouting
    local prerouting_rules=$(echo "$table_output" | sed -n '/chain prerouting {/,/}/p')
    if [ -n "$prerouting_rules" ]; then
        log_and_print "Rules in prerouting chain:" 2
        echo "$prerouting_rules"
    fi
    
    # Show the actual rules in forward
    local forward_rules=$(echo "$table_output" | sed -n '/chain forward {/,/}/p')
    if [ -n "$forward_rules" ]; then
        log_and_print "Rules in forward chain:" 2
        echo "$forward_rules"
    fi
    
    # Check if dynamic sets have been created
    local dynamic_sets=$(echo "$table_output" | sed -n '/set.*dynamic/,/}/p')
    if [ -z "$dynamic_sets" ]; then
        log_and_print "No dynamic sets found!" 0
    else
        log_and_print "Dynamic sets:" 2
        echo "$dynamic_sets"
    fi
}

# Fast geolocation: a second process next to the run loop ('geomate.sh fastlane', started
# by run) that gives a new server its verdict within seconds instead of after the next
# harvest and geolocation run. The kernel collects the servers without a verdict in the
# _pending set of each filter (add_pending_set). Every FAST_TICK seconds the process reads
# the counter pending_new and, when it has changed, makes a pass (fast_pass): it asks
# ip-api for the new addresses at once ('geolocate.sh fast'), keeps the answers in RAM
# ($FAST_DIR) and enters the verdicts into _allowed and _blocked in one nft batch
# (fast_apply). The harvest, the trigger and 'geolocate.sh specific' work as without it
# and take the answer from RAM instead of asking again; fast_prune then drops it there.
# The process only brings a request forward: when it fails, everything works as without
# it. It never restarts Geomate and never writes to $NFT_ERROR_LOG or to flash.
# Files in $FAST_DIR, each with one writer:
#   answers/<filter name>.json  answers the geo data file of the filter lacks (this process)
#   last.json, ask              located answers and all addresses of the last answered
#                               request (geolocate.sh fast, this process)
#   retry_at                    uptime second from which a refused request may get through
#                               (geolocate.sh fast)
#   prune                       flag of the run loop: the geo data files may have new lines
#   active                      PID of this process: while it lives, the other geolocate.sh
#                               runs leave it requests
#   pass, apply.json, batch.nft, *.new   work files of this process
# $1: PID of the run loop that started the process
fast_lane() {
    local loop_pid="$1" pid counter last_counter="" now rest
    # Every pass reads the configuration the sets were built from
    local UCI_CONFIG_DIR="$BUILT_CONFIG_DIR"
    case "$loop_pid" in ''|*[!0-9]*) return 1 ;; esac
    # A geolocate.sh without the fast mode would take each request for a manual full run
    if ! grep -q '^fast_request()' /etc/geolocate.sh 2>/dev/null; then
        log_and_print "Fast geolocation is off: /etc/geolocate.sh has no fast mode" 0
        return 1
    fi
    fast_retry_at=0      # Uptime second of the next pass without a new server, 0 for none
    fast_ask_until=0     # No request before this uptime second
    fast_batch_until=0   # No nft batch before this uptime second
    fast_fails=0         # Failed requests in a row
    fast_batch_failed=0  # 1 once a failed batch was logged as an error
    fast_capped=0        # 1 while FAST_MAX_ANSWERS holds back a request
    fast_prune_due=0     # 1 when a cleanup waits for the gates of a pass

    mkdir -p "$FAST_DIR/answers" || return 1
    rm -f "$FAST_DIR/pass" "$FAST_DIR/apply.json" "$FAST_DIR/batch.nft" "$FAST_DIR"/*.new "$FAST_DIR"/answers/*.new
    echo "$$" > "$FAST_DIR/active.new" && mv "$FAST_DIR/active.new" "$FAST_DIR/active"
    trap 'read -r pid 2>/dev/null < "$FAST_DIR/active"; [ "$pid" != "$$" ] || rm -f "$FAST_DIR/active"' EXIT
    trap 'exit 0' INT TERM HUP
    # The first pass drops what the previous process left that is on flash by now
    : > "$FAST_DIR/prune"
    fast_answers=$(cat "$FAST_DIR"/answers/*.json 2>/dev/null | wc -l)
    log_and_print "Fast geolocation is on" 1

    while :; do
        # A stop deletes the table, a restart writes the PID of its own loop
        pid=""
        read -r pid 2>/dev/null < "$PID_FILE"
        [ "$pid" = "$loop_pid" ] && [ -d "/proc/$loop_pid" ] || exit 0
        counter=$(nft list counter inet geomate pending_new 2>/dev/null) || exit 0
        read -r now rest < /proc/uptime
        if [ "$counter" != "$last_counter" ] || [ -f "$FAST_DIR/prune" ] ||
            { [ "$fast_retry_at" -ne 0 ] && [ "${now%%.*}" -ge "$fast_retry_at" ]; }; then
            last_counter="$counter"
            # An answered request is entered at once, by a second pass that asks nothing
            fast_pass && fast_pass noask
        fi
        sleep "$FAST_TICK"
    done
}

# Note uptime second $1 for the next pass that does not wait for a new server
fast_retry() {
    [ "$fast_retry_at" -ne 0 ] && [ "$fast_retry_at" -le "$1" ] || fast_retry_at="$1"
}

# Gates of a pass: a finished start, whose sets match its configuration copy
# (set_update_gate). Loads that copy. Returns 1 with the reason in $gate_reason
fast_gates() {
    if [ -f "$LOADING_FLAG" ] || [ ! -f "$BUILT_CONFIG_DIR/geomate" ]; then
        gate_reason="no finished start"
        return 1
    fi
    set_update_gate pending || return 1
    # A stop may have removed the copy by now: an empty configuration is no filter list
    config_load 'geomate' || { gate_reason="no configuration copy of the last start"; return 1; }
    set_update_gate sets
}

# config_foreach callback of fast_pass: for an enabled filter with a region and an IP list
# print the line 'set <set name prefix>' and the listing of its _pending set. Without a
# region there is no verdict, without a list the answer would never reach the geo data.
# The regions are read as the set builders read them: 'list allowed_region' only
fast_list_pending() {
    local name enabled ip_list set_name allowed_regions=""
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0
    config_get ip_list "$1" 'ip_list'
    config_list_foreach "$1" 'allowed_region' append_allowed_region
    [ -n "$ip_list" ] && [ -n "$allowed_regions" ] || return 0
    config_get name "$1" 'name'
    filter_set_name "$name" || return 0
    printf 'set %s\n' "$set_name"
    nft list set inet geomate "${set_name}_pending" 2>/dev/null
}

# One pass of the fast geolocation. A single awk reads the addresses of the last answered
# request (ask), the answers in RAM and the _pending sets, and writes file pass with one
# line per element, the first that applies:
#   keep <set> <ip> <time left>   parked: the element has a timeout of its own
#   park <set> <ip>   private or reserved address (the classes of is_valid_public_ip)
#   apply <set> <ip>  an answer with coordinates is in RAM
#   park <set> <ip>   the address was in the last answered request, without success
#   ask <ip>          once per address, at most 100 (one ip-api request)
# Then the verdicts (fast_apply), one request (fast_ask) and the cleanup (fast_prune).
# A request waits when the verdicts could not be entered: the answers of the last one
# are not all in answers/ yet. $1 = noask: send no request. Returns 0 when a request was
# answered, 1 otherwise
fast_pass() {
    local noask="$1" now rest verdicts asks entered=1 answered=1
    read -r now rest < /proc/uptime
    now="${now%%.*}"
    fast_retry_at=0

    # A gate that is shut waits for the next new server and restarts nothing
    if ! fast_gates; then
        log_and_print "Fast geolocation waits: $gate_reason" 2
        [ ! -f "$FAST_DIR/prune" ] || { rm -f "$FAST_DIR/prune"; fast_prune_due=1; }
        return 1
    fi

    : > "$FAST_DIR/pass"
    rm -f "$FAST_DIR/ask.new"
    set -- $({
        cat "$FAST_DIR/ask" "$FAST_DIR"/answers/*.json "$FAST_DIR/last.json" 2>/dev/null
        config_foreach fast_list_pending 'geo_filter'
    } | awk -v pass="$FAST_DIR/pass" -v ask="$FAST_DIR/ask.new" '
        !set && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { asked[$0] = 1; next }
        !set && substr($0, 1, 1) == "{" {
            if (/"lat":-?[0-9]/ && /"lon":-?[0-9]/ && match($0, /"query":"[^"]*"/))
                answered[substr($0, RSTART + 9, RLENGTH - 10)] = 1
            next
        }
        # A set is listed completely: park what fits next to its parked elements, which the
        # batch adds again, at most 200 of the 256. A park beyond that is no verdict and
        # causes no batch
        function end_set(    i) {
            for (i = 1; i <= parks && kept + i <= 200; i++) { print "park", set, park[i] > pass; verdicts++ }
            parks = 0
            kept = 0
        }
        $1 == "set" && NF == 2 { end_set(); set = $2; next }
        set {
            n = split($0, element, ",")
            for (i = 1; i <= n; i++) {
                if (!match(element[i], /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) continue
                ip = substr(element[i], RSTART, RLENGTH)
                if (element[i] ~ / timeout /) {
                    left = match(element[i], /expires [0-9a-z]+/) ? substr(element[i], RSTART + 8, RLENGTH - 8) : ""
                    print "keep", set, ip, left > pass
                    kept++
                    continue
                }
                split(ip, o, ".")
                if (o[1] == 10 || o[1] == 127 || o[1] == 0 || o[1] >= 224 ||
                    (o[1] == 172 && o[2] >= 16 && o[2] <= 31) ||
                    (o[1] == 192 && o[2] == 168) || (o[1] == 169 && o[2] == 254)) {
                    park[++parks] = ip
                } else if (ip in answered) {
                    print "apply", set, ip > pass; verdicts++
                } else if (ip in asked) {
                    park[++parks] = ip
                } else if (!(ip in ask_seen) && asks < 100) {
                    ask_seen[ip] = 1
                    print "ask", ip > pass; print ip > ask; asks++
                }
            }
        }
        END { end_set(); print verdicts + 0, asks + 0 }')
    verdicts="${1:-0}"
    asks="${2:-0}"

    if [ "$verdicts" -gt 0 ]; then
        if [ "$now" -lt "$fast_batch_until" ]; then
            fast_retry "$fast_batch_until"
            entered=0
        else
            fast_apply || entered=0
        fi
    fi

    if [ "$asks" -gt 0 ] && [ "$entered" -eq 1 ]; then
        if [ -n "$noask" ]; then
            # More addresses than one request takes, or new ones: the next tick asks
            fast_retry "$now"
        elif [ "$now" -lt "$fast_ask_until" ]; then
            fast_retry "$fast_ask_until"
        elif [ "$fast_answers" -ge "$FAST_MAX_ANSWERS" ]; then
            # Until a geolocation run has written answers to the geo data (fast_prune)
            [ "$fast_capped" -eq 1 ] || log_and_print "Fast geolocation holds $fast_answers answers in RAM, no request before the next cleanup" 1
            fast_capped=1
        else
            fast_ask && answered=0
        fi
    fi

    if [ -f "$FAST_DIR/prune" ] || [ "$fast_prune_due" -eq 1 ]; then
        fast_prune
    fi
    return "$answered"
}

# Request of a pass: ask ip-api for the 'ask' addresses (ask.new). Returns 0 when the
# request was answered. A failed request pauses all requests for FAST_FAIL_PAUSE seconds,
# a refused one until the second geolocate.sh names. There is no state per address: what
# is still in a _pending set after the pause is asked again
fast_ask() {
    local rv now rest pause n=0 retry="" pid=""
    /etc/geolocate.sh fast "$FAST_DIR/ask.new" "$FAST_DIR/last.json.new"
    rv=$?
    # A restart during the request: the work files belong to the process of the new loop
    read -r pid 2>/dev/null < "$PID_FILE"
    [ "$pid" = "$loop_pid" ] || exit 0
    # Exit 0 without the answer file is not the fast mode of geolocate.sh: a failed request
    [ "$rv" -ne 0 ] || [ -f "$FAST_DIR/last.json.new" ] || rv=1
    read -r now rest < /proc/uptime
    now="${now%%.*}"
    case "$rv" in
        0)
            # The answers first: a break between the two must not park answered addresses
            mv "$FAST_DIR/last.json.new" "$FAST_DIR/last.json" && mv "$FAST_DIR/ask.new" "$FAST_DIR/ask" || return 1
            fast_fails=0
            return 0
            ;;
        2)
            read -r retry 2>/dev/null < "$FAST_DIR/retry_at"
            case "$retry" in ''|*[!0-9]*) retry=$((now + 4)) ;; esac
            fast_ask_until="$retry"
            log_and_print "Fast geolocation: no request free for $((retry - now)) s" 2
            ;;
        *)
            fast_fails=$((fast_fails + 1))
            for pause in $FAST_FAIL_PAUSE; do
                n=$((n + 1))
                [ "$n" -lt "$fast_fails" ] || break
            done
            fast_ask_until=$((now + pause))
            log_and_print "Fast geolocation: request failed, the next one waits $pause s" 1
            ;;
    esac
    fast_retry "$fast_ask_until"
    return 1
}

# Number of entries of comma-separated list $1, in $list_count
count_list() {
    local IFS=,
    set -- $1
    list_count=$#
}

# config_foreach callback of fast_apply: append the commands for a filter with 'apply' or
# 'park' lines to $fast_batch. The answer lines of its 'apply' addresses go to apply.json,
# the first line per address, and those its file in answers/ lacks are added there, so
# every later set build has them. split_geo_data gives the verdict as at start and reload,
# from the configuration copy, and leaves out an address inside an allowed_ip or
# blocked_ip entry: the entry decides, and 'add element' of an address inside a prefix
# of the set would fail the whole batch. The _pending set is flushed ('delete element'
# fails for an expired element) and gets its parked addresses back: a server that still
# has no verdict returns with its next packet
fast_apply_filter() {
    local name enabled set_name line applies parked result added
    local allowed_entries blocked_entries geo_allowed="" geo_blocked="" allowed_regions=""
    local answers_file allowed_count=0 blocked_count=0 nl='
'
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0
    config_get name "$1" 'name'
    filter_set_name "$name" || return 0
    # Its line of $fast_sets: "<set> <number of apply lines> <elements to park>"
    case "$nl$fast_sets" in *"$nl$set_name "*) ;; *) return 0 ;; esac
    line="$nl$fast_sets"
    line="${line#*"$nl$set_name "}"
    line="${line%%"$nl"*}"
    applies="${line%% *}"
    parked="${line#* }"
    [ "$parked" != "$line" ] || parked=""

    # No verdict without a 'list allowed_region', as in every set build: a reload may have
    # removed the last one since the pass, and split_geo_data would block every address
    config_list_foreach "$1" 'allowed_region' append_allowed_region
    if [ "$applies" -gt 0 ] && [ -n "$allowed_regions" ]; then
        answers_file="$FAST_DIR/answers/${name}.json"
        added=$({
            cat "$FAST_DIR/pass"
            echo '#own'
            cat "$answers_file"
            echo '#all'
            cat "$FAST_DIR"/answers/*.json "$FAST_DIR/last.json"
        } 2>/dev/null | awk -v set="$set_name" -v apply="$FAST_DIR/apply.json" -v own="$answers_file.new" '
            BEGIN { printf "" > apply; printf "" > own }
            $1 == "apply" { if ($2 == set) want[$3] = 1; next }
            $0 == "#own" { part = 1; next }
            $0 == "#all" { part = 2; next }
            part == 1 { print > own }
            part && match($0, /"query":"[^"]*"/) {
                ip = substr($0, RSTART + 9, RLENGTH - 10)
                if (!(ip in want) || (ip in done)) next
                done[ip] = 1
                print > apply
                if (part == 2) { print > own; added++ }
            }
            END { print added + 0 }')
        if [ "${added:-0}" -gt 0 ] && mv "$answers_file.new" "$answers_file"; then
            fast_answers=$((fast_answers + added))
        else
            rm -f "$answers_file.new"
        fi
        filter_set_entries "$1" "$name" "$set_name" 0
        result=$(split_geo_data "$FAST_DIR/apply.json" "$allowed_regions" "$allowed_entries" "$blocked_entries")
        geo_allowed="${result%%"$nl"*}"
        result="${result#*"$nl"}"
        geo_blocked="${result%%"$nl"*}"
        count_list "$geo_allowed"
        allowed_count="$list_count"
        count_list "$geo_blocked"
        blocked_count="$list_count"
        fast_log="${fast_log}Fast geolocation of $name: $allowed_count allowed, $blocked_count blocked$nl"
    fi
    {
        print_set_elements "${set_name}_allowed" "$geo_allowed"
        print_set_elements "${set_name}_blocked" "$geo_blocked"
        printf 'flush set inet geomate %s\n' "${set_name}_pending"
        [ -z "$parked" ] || printf 'add element inet geomate %s { %s }\n' "${set_name}_pending" "$parked"
    } >> "$fast_batch"
}

# Verdicts of a pass: enter the 'apply' addresses of file pass into the sets of their
# filters and park the 'park' addresses for an hour (private, reserved, not located), all
# in one nft batch under the sets lock. $now is the uptime second of the pass. Returns 1
# when the verdicts are not entered: without the lock the next tick tries again, a failed
# batch pauses the batches for 60 s. Its answers are in answers/ by then, so the next set
# build of start, reload or reload_geo enters them
fast_apply() {
    local line error_output nl='
'
    fast_batch="$FAST_DIR/batch.nft"
    if ! acquire_sets_lock "$FAST_LOCK_WAIT"; then
        fast_retry "$now"
        return 1
    fi
    # Stop and start take no sets lock, and a reload has replaced the configuration copy:
    # check again what may have changed during the wait
    if reload_geo_superseded; then
        release_sets_lock
        return 1
    fi
    if ! fast_gates; then
        log_and_print "Fast geolocation waits: $gate_reason" 2
        release_sets_lock
        return 1
    fi

    # Per set with verdicts: the number of its 'apply' lines and the elements to park.
    # Those parked already come first, with the time they have left, so a batch does not
    # renew their hour; then the new ones. fast_pass keeps both within 200 of the 256
    fast_sets=$(awk '
        $1 == "apply" { applies[$2]++; if (!($2 in seen)) { seen[$2] = 1; order[++n] = $2 } }
        $1 == "park" { park[$2] = park[$2] ", " $3 " timeout 1h"; if (!($2 in seen)) { seen[$2] = 1; order[++n] = $2 } }
        $1 == "keep" { keep[$2] = keep[$2] ", " $3 " timeout 1h" ($4 == "" ? "" : " expires " $4) }
        END { for (i = 1; i <= n; i++) print order[i], applies[order[i]] + 0, substr(keep[order[i]] park[order[i]], 3) }' "$FAST_DIR/pass")
    : > "$fast_batch"
    fast_log=""
    config_foreach fast_apply_filter 'geo_filter'

    if [ -s "$fast_batch" ] && ! error_output=$(nft -f "$fast_batch" 2>&1); then
        # A stop that began after the check has deleted the table
        if ! reload_geo_superseded; then
            if [ "$fast_batch_failed" -eq 0 ]; then
                log_and_print "Error: fast geolocation batch failed: ${error_output%%"$nl"*}" 0
                fast_batch_failed=1
            else
                log_and_print "Fast geolocation batch failed: ${error_output%%"$nl"*}" 2
            fi
            fast_batch_until=$((now + 60))
            fast_retry "$fast_batch_until"
        fi
        release_sets_lock
        return 1
    fi
    release_sets_lock
    # The web interface looks the servers with a new verdict up again
    [ -z "$fast_log" ] || rm -f "$IP_CACHE_FILE"
    printf '%s' "$fast_log" | while IFS= read -r line; do
        log_and_print "$line" 1
    done
    return 0
}

# config_foreach callback of fast_prune: add the name of an enabled filter to $fast_names
fast_enabled_name() {
    local name enabled
    config_get enabled "$1" 'enabled' '0'
    [ "$enabled" = "0" ] && return 0
    config_get name "$1" 'name'
    fast_names="${fast_names}${name}|"
}

# Cleanup of a pass, after each trigger run of the loop (flag file prune): drop the answers
# in RAM that the geo data file of their filter holds by now, and the answers of filters
# that are gone or disabled. Under the sets lock, like the set builds that read both
# files; without it the next tick tries again. Then count the answers anew
fast_prune() {
    local file name geo_file
    if ! acquire_sets_lock "$FAST_LOCK_WAIT"; then
        : > "$FAST_DIR/prune"
        return 1
    fi
    rm -f "$FAST_DIR/prune"
    fast_prune_due=0
    fast_names="|"
    config_foreach fast_enabled_name 'geo_filter'
    for file in "$FAST_DIR"/answers/*.json; do
        [ -f "$file" ] || continue
        name="${file##*/}"
        name="${name%.json}"
        case "$fast_names" in
            *"|$name|"*) ;;
            *) rm -f "$file"; continue ;;
        esac
        geo_file="${GEOMATE_DATA_DIR}/${name}_geo_data.json"
        [ -s "$file" ] && [ -f "$geo_file" ] || continue
        # Rewritten only when a line goes
        if awk 'function query(line) {
                return match(line, /"query":"[^"]*"/) ? substr(line, RSTART, RLENGTH) : line
            }
            FILENAME == ARGV[1] { on_flash[query($0)] = 1; next }
            query($0) in on_flash { dropped = 1; next }
            { print }
            END { exit !dropped }' "$geo_file" "$file" > "$file.new"; then
            mv "$file.new" "$file"
            [ -s "$file" ] || rm -f "$file"
        else
            rm -f "$file.new"
        fi
    done
    release_sets_lock
    fast_answers=$(cat "$FAST_DIR"/answers/*.json 2>/dev/null | wc -l)
    # Room for the request that FAST_MAX_ANSWERS held back
    if [ "$fast_capped" -eq 1 ] && [ "$fast_answers" -lt "$FAST_MAX_ANSWERS" ]; then
        fast_capped=0
        fast_retry "$now"
    fi
}

# Execute the Geomate trigger script, after the daily IP expiry when it is due.
# geolocate.sh applies new geo data itself (reload_geo). GEOMATE_FROM_LOOP tells it the PID
# of this loop: when reload_geo fails, it only leaves $GEO_RESTART_FLAG, and the loop
# restarts once the trigger has recorded its progress (last processed lists, queue, daily
# run), from outside the service (restart_service). $1: the loop's next cycle, which a
# reload_geo writes into the status meanwhile (GEOMATE_NEXT_CYCLE)
run_geomate_trigger() {
    expire_ips_if_due
    GEOMATE_FROM_LOOP="$$" GEOMATE_NEXT_CYCLE="$1" /etc/geomate_trigger.sh
    [ -f "$GEO_RESTART_FLAG" ] || return 0
    rm -f "$GEO_RESTART_FLAG"
    log_and_print "Geo data reload failed during the geolocation, restarting" 1
    restart_service || : > "$GEO_RESTART_FLAG"
}

# Remove what the start built for the fast geolocation, in one nft batch: the pending
# rules, the _pending sets and the counter. Called when its process is not started or is
# gone for good, so that a _pending set exists only while the process works on it. nft
# is called directly: a failure leaves the sets and must not turn reloads into restarts
remove_pending_sets() {
    {
        nft -a list chain inet geomate forward 2>/dev/null | \
            sed -n 's/.* counter name "\{0,1\}pending_new"\{0,1\} # handle \([0-9][0-9]*\)$/delete rule inet geomate forward handle \1/p'
        nft -t list table inet geomate 2>/dev/null | \
            sed -n 's/^[[:space:]]*set \(geomate_[^ ]*_pending\) {$/delete set inet geomate \1/p'
        echo 'delete counter inet geomate pending_new'
    } | nft -f - 2>/dev/null || log_and_print "Fast geolocation: could not remove its sets and rules" 1
}

# Main function to run the service
run() {
    # Copy of the configuration the sets are built from: the live reload compares
    # against it, the stop harvest takes the set names from it
    rm -rf "$BUILT_CONFIG_DIR" "${BUILT_CONFIG_DIR}.new"
    # Takeover claims of a process killed while taking over a stale sets lock, a restart
    # request of the previous run loop (this start fulfills it), status files a killed
    # writer left on flash (write_geolocation_status) and the PID file of a fast geolocation
    # that was killed (a new one writes its own)
    rm -rf "${SETS_LOCK}.stale."* "$GEO_RESTART_FLAG" "${GEOMATE_RUNTIME_DIR}/geolocation_status.json.tmp."* \
        "$FAST_DIR/active"
    copy_config "${BUILT_CONFIG_DIR}.new" || log_and_print "Error: failed to copy the configuration" 0

    load_config
    setup_geomate_d

    # Clean up expired IPs before loading filters; the loop repeats it daily
    cleanup_all_expired_ips
    last_expiry_time=$(date +%s)

    # Create loading flag file
    log_and_print "Creating loading flag file at $LOADING_FLAG" 1
    touch "$LOADING_FLAG"

    setup_nftables_and_filters
    [ -f "${BUILT_CONFIG_DIR}.new/geomate" ] && mv "${BUILT_CONFIG_DIR}.new" "$BUILT_CONFIG_DIR"

    # Remove loading flag file
    log_and_print "Removing loading flag file at $LOADING_FLAG" 1
    rm -f "$LOADING_FLAG"

    # Write initial geolocation status
    write_geolocation_status

    log_and_print "Service is running" 0
    echo $$ > "$PID_FILE"
    
    # Log operational mode at startup
    if [ "$operational_mode" = "monitor" ]; then
        log_and_print "MONITOR MODE ACTIVE - Connections are tracked but NOT blocked" 0
    elif [ "$operational_mode" = "static" ]; then
        log_and_print "Running in static mode - checking for IP list changes" 1
        
        while true; do
            # Run geomate trigger to check for IP list changes and daily updates
            run_geomate_trigger
            # After the trigger, so the status shows its run
            write_geolocation_status "$(($(date +%s) + 3600))"
            sleep 3600  # Check every hour (3600 seconds)
        done
    fi
    
    # Fast geolocation next to the loop, when the start gave every filter its rules and at
    # least one its _pending set. Its own call of the script, not a subshell: the sets
    # lock names $$, which a subshell shares with the loop. Without the process its sets
    # go: a _pending set tells the web interface that the fast geolocation works on it
    local fast_pid="" fast_restarted=0
    if [ "$fast_lane_on" = "1" ]; then
        if [ "$fast_lane_filters" -gt 0 ] && [ ! -s "$NFT_ERROR_LOG" ]; then
            /etc/geomate.sh fastlane "$$" &
            fast_pid=$!
        else
            [ "$fast_lane_filters" -eq 0 ] || log_and_print "Fast geolocation is off: the start had nft errors" 0
            remove_pending_sets
        fi
    fi

    SLEEP_DURATION=60  # Desired sleep duration

    last_check_time=$(date +%s)

    while true; do
        current_time=$(date +%s)
        
        # Calculate the remaining time until the next interval
        elapsed_time=$((current_time - last_check_time))
        remaining_time=$((CHECK_INTERVAL - elapsed_time))
        
        if [ $remaining_time -le 0 ]; then
            # Only perform dynamic updates in dynamic mode
            update_dynamic_ips
            run_geomate_trigger "$((current_time + CHECK_INTERVAL))"
            # The fast geolocation drops the answers this run wrote to the geo data
            [ -z "$fast_pid" ] || : > "$FAST_DIR/prune"
            fast_restarted=0
            # After the trigger, so the status shows its geolocation run
            write_geolocation_status "$((current_time + CHECK_INTERVAL))"
            last_check_time=$current_time
            remaining_time=$CHECK_INTERVAL
        fi

        # Sleep for the minimum time between SLEEP_DURATION and remaining_time
        sleep_duration=$SLEEP_DURATION
        if [ $remaining_time -lt $SLEEP_DURATION ]; then
            sleep_duration=$remaining_time
        fi

        # A fast geolocation that has ended is started again, once per check interval. A
        # second end in the same interval turns it off until the next start of the service
        if [ -n "$fast_pid" ] && ! kill -0 "$fast_pid" 2>/dev/null; then
            if [ "$fast_restarted" -eq 0 ]; then
                log_and_print "Fast geolocation has ended, starting it again" 1
                /etc/geomate.sh fastlane "$$" &
                fast_pid=$!
                fast_restarted=1
            else
                log_and_print "Fast geolocation has ended again: it stays off until the next start" 0
                fast_pid=""
                remove_pending_sets
                rm -f "$FAST_DIR/active"
            fi
        fi

        sleep $sleep_duration
    done
}

# Clean up nftables rules when the service is stopped
cleanup_nftables() {
    log_and_print "Cleaning up nftables rules..." 1
    # The configuration copy first: a reload_geo that finds the table gone then sees the
    # stop (reload_geo_superseded) and does not restart Geomate
    rm -rf "$BUILT_CONFIG_DIR"
    nft delete table inet geomate 2>/dev/null
    log_and_print "nftables rules cleaned up" 1
}

# Handle script arguments
case "$1" in
    cleanup)
        cleanup_nftables
        ;;
    harvest)
        # Called by stop_service while the table still exists
        load_config
        harvest_all || exit 1
        ;;
    reload)
        # Called by reload_service; exit 1 means a restart is needed
        load_config
        acquire_sets_lock || exit 1
        reload_regions
        reload_status=$?
        rm -rf "${GEOMATE_TMP_DIR}/reload"
        release_sets_lock
        exit "$reload_status"
        ;;
    reload_geo)
        # Called by geolocate.sh after it rewrote geo data; exit 1 means a restart is needed
        shift
        load_config
        run_reload_geo "$@"
        exit $?
        ;;
    fastlane)
        # Started by run only, next to its loop (fast_lane); $2: the PID of the loop
        load_config
        fast_lane "$2"
        ;;
    capabilities)
        # Stable contract for the web interface: one line of space-separated feature
        # tokens. Tokens are only added, never renamed or removed. Reads no
        # configuration, takes no lock and writes nothing. An older geomate.sh prints
        # the usage and exits 1, which means no capabilities.
        # src_ip_multi: Source IP accepts several entries and exceptions with ! or !=
        # set_counters: each element of a filter's _dynamic set carries 'counter packets N
        # bytes M' (static mode has no _dynamic set)
        # blocked_ip: 'list blocked_ip' (and the older 'option blocked_ips') blocks its
        # servers inside the regions too, and changes of 'list blocked_ip' reload live
        # geolocate_status: every full geolocate.sh run holds /tmp/geomate/geolocation.lock
        # (PID on line 1, start epoch on line 2) and a second one exits with 3;
        # 'geolocate.sh start' starts the manual run detached (exit 0, 3 when running, 1 when
        # it cannot start)
        # geo_reload: new geo data refills the filter's sets in place ('geomate.sh
        # reload_geo'), without a restart; geolocate.sh restarts only when that fails
        # rx_counters: in dynamic and monitor mode each enabled filter has a set _rx with
        # 'counter packets N bytes M' per server: what the server sent to the filter's
        # devices and ports while they sent to it (_ui_dynamic), from the first such packet
        # until it was idle for an hour. A filter without working rules (see the nft errors)
        # or whose protocol is an nft expression has none: its count is unknown
        # ui_update: '/etc/init.d/geomate update -y' installs newer versions without the
        # question; 'update_start -y | -v release | -v snapshot' starts that update detached
        # (exit 0 started, 3 running already, 1 not started or any other argument). A run
        # holds /tmp/geomate/update.lock (PID on line 1, start epoch on line 2), writes
        # /tmp/geomate/update_result.json before it releases the lock, and one started by
        # update_start writes its output to /tmp/geomate/update.log
        # fast_verdict: this backend has the fast geolocation (fast_lane), which gives a
        # new server its verdict within seconds. Whether it runs shows the table: in
        # dynamic and monitor mode with geolocation_mode frequent each enabled filter with
        # working rules has a set _pending, and without that set it is off for the filter.
        # The set exists only while the process of the fast geolocation runs: not with an
        # nft before 1.1.1 and not after a start with nft errors.
        # An element with a timeout of its own is parked (private, reserved or not
        # located), every other one is a server that waits for its geolocation
        # preserve_files: the global option preserve_files (default 1) makes every start
        # write /lib/upgrade/keep.d/geomate, so a firmware upgrade that keeps the settings
        # keeps Geomate's files, IP lists and geo data; 0 removes that file at the next start
        printf '%s\n' 'src_ip_multi set_counters blocked_ip geolocate_status geo_reload check_interval rx_counters ui_update fast_verdict preserve_files'
        ;;
    run)
        run
        ;;
    *)
        echo "Usage: $0 {run|cleanup|harvest|reload|reload_geo|capabilities}"
        exit 1
esac

exit 0
