#!/bin/sh
#
# DirtyWrap (CVE-2026-145930) checker

# Page-cache corruption in the kernel's TLS (kTLS) code. After a splice
# of a file into a TLS record, sk_msg_clone() can grow an existing entry
# instead of adding a new one, leaving the send cursor on an empty slot;
# the next send() wraps the ring and writes into the spliced file's
# page-cache pages. Overwrite /bin/su and any later run of su is root.
# Introduced v4.20 (d829e9c4112b), fixed v7.4-rc6 (80a141905909), with
# the fix released to stable branches on Dec 14 2026.
#
# The bug is only reachable through kTLS, so we first look for the tls
# module. If it is not available, nothing can be exploited. Otherwise we
# check the kernel version against the affected range (v4.18 .. v7.4)
# and, for in-range kernels, the kernel build date against the stable
# fix. The kTLS sk_msg rework landed upstream in v4.20, but RHEL 8.x
# (4.18) backported it, so the floor sits at 4.18; older LTS lines
# (SLES 12 = 4.12, RHEL 7 = 3.10) never got it. Distro kernels carry
# build revisions, so we compare only major.minor and treat the range
# conservatively.
#
# The verdict is about the kernel, not the current runtime state: if tls is
# present but not loaded, we still report VULNERABLE, with a note, since the
# exploit can load the module itself.

mod_available() {
    modinfo "$1" >/dev/null 2>&1 && return 0
    grep -q "CONFIG_$(echo "$1" | tr 'a-z' 'A-Z')=y" /boot/config-$(uname -r) 2>/dev/null && return 0
    grep -q "CONFIG_$(echo "$1" | tr 'a-z' 'A-Z')=y" /lib/modules/$(uname -r)/config 2>/dev/null && return 0
    zcat /proc/config.gz 2>/dev/null | grep -q "CONFIG_$(echo "$1" | tr 'a-z' 'A-Z')=y" && return 0
    grep -q "^$1 " /proc/modules 2>/dev/null && return 0
    return 1
}

if ! mod_available tls; then
    echo "NOT VULNERABLE: tls (kTLS) module not available"
    exit 1
fi

# Is tls currently active? This does not change the verdict - the exploit
# can load the module itself - but if it is neither loaded nor built into
# the kernel, the operator may need root to modprobe it first (e.g. when
# unprivileged autoload is blocked by AppArmor's userns restriction).
if grep -q "^tls " /proc/modules 2>/dev/null; then
    tls_state="tls loaded"
elif grep -q 'CONFIG_TLS=y' /boot/config-$(uname -r) 2>/dev/null \
    || grep -q 'CONFIG_TLS=y' /lib/modules/$(uname -r)/config 2>/dev/null \
    || zcat /proc/config.gz 2>/dev/null | grep -q 'CONFIG_TLS=y'; then
    tls_state="tls built-in"
else
    tls_state="tls not loaded"
fi

kver=$(uname -r)
maj=$(echo "$kver" | cut -d. -f1)
min=$(echo "$kver" | cut -d. -f2)

# Kernel versions before v4.18 don't have the vulnerable code (the kTLS
# rework is upstream in v4.20 and backported to RHEL 8.x's 4.18).
if [ "$maj" -lt 4 ] 2>/dev/null; then
    echo "NOT VULNERABLE: kernel $kver (predates v4.18)"
    exit 1
fi
if [ "$maj" -eq 4 ] 2>/dev/null && [ "$min" -lt 18 ] 2>/dev/null; then
    echo "NOT VULNERABLE: kernel $kver (predates v4.18)"
    exit 1
fi

# v7.4-rc6 carries the fix.
if [ "$maj" -gt 7 ] 2>/dev/null; then
    echo "NOT VULNERABLE: kernel $kver (>= v7.4, patched)"
    exit 1
fi
if [ "$maj" -eq 7 ] 2>/dev/null && [ "$min" -ge 4 ] 2>/dev/null; then
    echo "NOT VULNERABLE: kernel $kver (>= v7.4, patched)"
    exit 1
fi

# In range. Compare the build date against the Dec 14 2026 stable fix.
vinfo=$(uname -v)
bdate=$(echo "$vinfo" | grep -oE '[A-Z][a-z]{2} {1,2}[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [-+A-Za-z0-9]+ [0-9]{4}')
[ -z "$bdate" ] && bdate=$(echo "$vinfo" | grep -oE '[0-9]{1,2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [-+A-Za-z0-9]+')

bts=$(date -d "$bdate" +%s 2>/dev/null)
pts=$(date -d "Dec 14 2026" +%s)

# Route: >= 6.5 has splice_to_socket(), older kernels race.
if [ "$maj" -gt 6 ] 2>/dev/null || { [ "$maj" -eq 6 ] 2>/dev/null && [ "$min" -ge 5 ] 2>/dev/null; }; then
    route="deterministic route, has splice_to_socket"
else
    route="race route"
fi

if [ -z "$bdate" ] || [ -z "$bts" ]; then
    echo "VULNERABLE: kernel $kver (could not determine build date; $route; $tls_state)"
    exit 0
elif [ "$bts" -lt "$pts" ] 2>/dev/null; then
    echo "VULNERABLE: kernel $kver built $bdate ($route; $tls_state)"
    exit 0
else
    echo "NOT VULNERABLE: kernel $kver built $bdate (after Dec 14 2026 fix)"
    exit 1
fi
