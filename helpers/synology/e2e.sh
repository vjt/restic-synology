#!/usr/bin/env bash
#
# End-to-end check of the synology build on a Synology DSM host.
#
# Usage, as root on DSM:
#
#   e2e.sh SHARE FORK UPSTREAM WORKDIR
#
#   SHARE     absolute path of an empty shared folder created for this test
#             (for example with synoshare --add). Everything below it is created,
#             changed and restored over, and its own ACL is overwritten by E3.
#             Never point it at a folder holding data. A folder inside it
#             may hold the two binaries.
#   FORK      restic built with -tags synology
#   UPSTREAM  restic built from the same upstream release, without the patch
#   WORKDIR   empty or missing directory outside SHARE: repository, cache, logs
#
# Checks:
#   E1  backup records synology.archive_bits (the ACL group, 0x3e0, of the DSM
#       archive bits) on files and dirs in ACL mode only; it stores the mode
#       stat reports for paths in Linux mode, and for paths in ACL mode the
#       mode it derives from the ACL, which differs for at least one of them
#   E2  restore into a folder of the share: ACL, archive bits, mode, owner and
#       mtime of every path identical to the source, share root included
#   E3  in-place restore over a tree put in Linux mode by chmod, share root
#       included: identical to the source
#   E4  restore below a Linux-mode folder: archive bits and own ACL entries kept;
#       the inherited entries are printed, they come from the new parent
#   E6  upstream restore of the same snapshot: ACLs stripped, one warning about
#       the unknown generic attribute
#
# Exit status: 0 when every check passes.

set -euo pipefail

if [ $# -ne 4 ]; then
	sed -n '3,30p' "$0" >&2
	exit 2
fi

SHARE=${1%/}
FORK=$(realpath "$2")
UPSTREAM=$(realpath "$3")
WORKDIR=${4%/}
ACLTOOL=/usr/syno/bin/synoacltool

die() {
	echo "e2e: $*" >&2
	exit 2
}

[ "$(id -u)" -eq 0 ] || die "must run as root"
[ -x "$ACLTOOL" ] || die "$ACLTOOL not found: not a DSM host"
case "$SHARE" in /*/*) ;; *) die "SHARE must be an absolute path below a volume" ;; esac
[ -d "$SHARE" ] || die "$SHARE is not a directory"
# The share must be empty, apart from DSM's @eaDir and a folder holding the binaries.
for entry in "$SHARE"/* "$SHARE"/.[!.]*; do
	[ -e "$entry" ] || [ -L "$entry" ] || continue
	case "$entry" in
	"$SHARE/@eaDir") ;;
	*) case "$FORK/" in "$entry"/*) continue ;; esac
		case "$UPSTREAM/" in "$entry"/*) continue ;; esac
		die "$SHARE is not empty: $entry" ;;
	esac
done
case "$($ACLTOOL -get-archive "$SHARE")" in
*is_support_ACL*) ;;
*) die "$SHARE is not in ACL mode" ;;
esac
case "$WORKDIR/" in "$SHARE"/*) die "WORKDIR must be outside SHARE" ;; esac

PARENT=$(dirname "$SHARE")
NAME=$(basename "$SHARE")
SRC=$SHARE/src

mkdir -p "$WORKDIR"
WORKDIR=$(realpath "$WORKDIR")
export RESTIC_REPOSITORY=$WORKDIR/repo
export RESTIC_PASSWORD=e2e # throwaway repository
export RESTIC_CACHE_DIR=$WORKDIR/cache

failures=0
pass() { echo "PASS $*"; }
fail() {
	echo "FAIL $*"
	failures=$((failures + 1))
}

# ACL entries: a group, a uid without a user, a deny entry.
ACE_GROUP_RX='group:users:allow:r-x---a-R-c--:fd--'
ACE_GROUP_RW='group:users:allow:rwxp--aARWc--:----'
ACE_DENY='everyone:*:deny:-w-p---------:fd--'
ACE_NOUSER='user:1999:allow:r-------R----:fd--'

make_fixture() {
	local s=$1
	mkdir "$s"

	mkdir "$s/inherit_own"
	$ACLTOOL -add "$s/inherit_own" "$ACE_GROUP_RX" >/dev/null
	echo own >"$s/inherit_own/file"
	$ACLTOOL -add "$s/inherit_own/file" "$ACE_GROUP_RW" >/dev/null
	echo inherited >"$s/inherit_own/plain"

	mkdir "$s/noinherit_own"
	$ACLTOOL -add "$s/noinherit_own" "$ACE_GROUP_RX" >/dev/null
	$ACLTOOL -del-archive "$s/noinherit_own" is_inherit >/dev/null
	echo below >"$s/noinherit_own/file"

	mkdir "$s/noinherit_empty"
	$ACLTOOL -del-archive "$s/noinherit_empty" is_inherit >/dev/null

	mkdir "$s/deny"
	$ACLTOOL -add "$s/deny" "$ACE_DENY" >/dev/null
	echo denied >"$s/deny/file"

	echo nouser >"$s/nouser"
	$ACLTOOL -addace "$s/nouser" "$ACE_NOUSER" >/dev/null
	chown 1999:100 "$s/nouser"

	echo readonly >"$s/readonly"
	$ACLTOOL -set-archive "$s/readonly" is_read_only >/dev/null

	echo ownergroup >"$s/owner_group"
	$ACLTOOL -set-archive "$s/owner_group" is_owner_group >/dev/null

	echo linux >"$s/linux_file"
	chmod 0644 "$s/linux_file"

	mkdir "$s/linux_dir"
	chmod 0755 "$s/linux_dir"
	echo child >"$s/linux_dir/child"
	mkdir "$s/moved_acl"
	$ACLTOOL -add "$s/moved_acl" "$ACE_GROUP_RX" >/dev/null
	echo moved >"$s/moved_acl/file"
	mv "$s/moved_acl" "$s/linux_dir/moved_acl"

	echo hardlink >"$s/hard1"
	$ACLTOOL -add "$s/hard1" "$ACE_GROUP_RW" >/dev/null
	ln "$s/hard1" "$s/hard2"

	ln -s inherit_own/file "$s/link"
	ln -s missing "$s/dangling"
	mkfifo "$s/fifo"

	find "$s" -depth -exec touch -h -d '2020-01-02 03:04:05.123456789' {} +
}

# acl_of prints the ACL and archive bits of one path.
acl_of() {
	$ACLTOOL -get "$1" 2>&1 || echo "synoacltool -get: exit $?"
	$ACLTOOL -getace "$1" 2>&1 || echo "synoacltool -getace: exit $?"
}

# meta prints the metadata compared by the checks, one block per path below
# root, paths relative to root. $2 = "noroot" leaves root itself out.
meta() {
	local root=$1 p f
	(cd "$root" && find . -name @eaDir -prune -o -print | LC_ALL=C sort) | while IFS= read -r p; do
		[ "$p" = . ] && [ "${2:-}" = noroot ] && continue
		f=$root/${p#./}
		echo "== $p"
		stat -c '%F %a %u %g %y' "$f"
		if [ -L "$f" ]; then
			readlink "$f"
			continue
		fi
		case "$(stat -c %F "$f")" in
		"regular file" | "regular empty file")
			stat -c 'links %h size %s' "$f"
			acl_of "$f"
			;;
		directory)
			acl_of "$f"
			;;
		esac
	done
}

# expected_bits prints the ACL group of the archive bits of a path, as restic
# should record it, or nothing for a path in Linux mode.
expected_bits() {
	local names v=0 n
	names=$($ACLTOOL -get-archive "$1")
	names=${names#Archive: }
	names=${names%% }
	[ "$names" = None ] && return 0
	for n in ${names//,/ }; do
		case $n in
		is_read_only) v=$((v | 0x20)) ;;
		is_inherit) v=$((v | 0x40)) ;;
		is_owner_group) v=$((v | 0x80)) ;;
		has_ACL) v=$((v | 0x100)) ;;
		is_support_ACL) v=$((v | 0x200)) ;;
		*)
			echo "unknown archive bit name: $n" >&2
			return 1
			;;
		esac
	done
	echo "$v"
}

# NODES is the jq filter that prints name, type, recorded archive bits and
# stored permission bits of every node of a tree.
NODES='.nodes[] | [.name, .type, (.generic_attributes["synology.archive_bits"] // "-" | tostring), ((.mode // 0) % 512 | tostring)] | @tsv'

# check_mode compares the stored permission bits $4 of the file or dir node $1
# (type $3, live copy at $2, expected archive bits $5) with the mode stat
# reports. For a path in Linux mode they must be the same. For a path in ACL
# mode stat reports what DSM computes from the ACL, and restic stores the mode
# it derives from the ACL itself.
check_mode() {
	local path=$1 live=$2 type=$3 stored=$4 want=$5 reported
	case $type in file | dir) ;; *) return 0 ;; esac
	reported=$(($(stat -c '0%a' "$live") & 0777))
	if [ "$want" = - ]; then
		[ "$stored" -eq "$reported" ] || printf 'BAD  %s mode %04o, stat reports %04o\n' "$path" "$stored" "$reported"
	elif [ "$stored" -eq "$reported" ]; then
		printf 'mode %s %04o, as stat reports\n' "$path" "$stored"
	else
		printf 'mode %s %04o derived, stat reports %04o\n' "$path" "$stored" "$reported"
	fi
}

# check_tree compares the attribute and the mode of every node below the
# snapshot path $1 (live copy at $2) with the live archive bits and mode.
check_tree() {
	local tree=$1 live=$2 name type got mode want
	"$FORK" cat tree "$SNAP:$tree" | jq -r "$NODES" |
		while IFS=$'\t' read -r name type got mode; do
			case $type in
			file | dir) want=$(expected_bits "$live/$name") ;;
			*) want= ;;
			esac
			[ -n "$want" ] || want=-
			if [ "$got" = "$want" ]; then
				echo "ok   $tree/$name $type $got"
			else
				echo "BAD  $tree/$name $type got $got want $want"
			fi
			check_mode "$tree/$name" "$live/$name" "$type" "$mode" "$want"
			if [ "$type" = dir ]; then
				check_tree "$tree/$name" "$live/$name"
			fi
		done
}

echo "e2e: $(date '+%F %T') fork $("$FORK" version | head -1)"
echo "e2e: upstream $("$UPSTREAM" version | head -1)"

make_fixture "$SRC"
meta "$SRC" >"$WORKDIR/golden.src"
acl_of "$SHARE" >"$WORKDIR/golden.root"
stat -c '%F %a %u %g' "$SHARE" >>"$WORKDIR/golden.root"

"$FORK" init >"$WORKDIR/init.log" 2>&1
# A relative path: the tree starts at the share, without the volume above it.
(cd "$PARENT" && "$FORK" backup --host e2e "$NAME/src") >"$WORKDIR/backup.log" 2>&1 ||
	die "fork backup failed, see $WORKDIR/backup.log"
SNAP=$("$FORK" snapshots --json | jq -r '.[-1].id')

# E1
{
	"$FORK" cat tree "$SNAP" | jq -r "$NODES" |
		while IFS=$'\t' read -r name type got mode; do
			want=$(expected_bits "$SHARE")
			[ -n "$want" ] || want=-
			if [ "$got" = "$want" ]; then echo "ok   $name $type $got"; else echo "BAD  $name $type got $got want $want"; fi
			check_mode "$name" "$SHARE" "$type" "$mode" "$want"
		done
	check_tree "$NAME" "$SHARE"
} >"$WORKDIR/e1.log"
if grep -q '^BAD' "$WORKDIR/e1.log" || ! grep -q '^ok' "$WORKDIR/e1.log"; then
	fail "E1 attributes and modes in the snapshot, see $WORKDIR/e1.log"
elif ! grep -q '^mode .* derived, ' "$WORKDIR/e1.log"; then
	fail "E1 no path in ACL mode has a stored mode other than the one stat reports, see $WORKDIR/e1.log"
else
	pass "E1 attributes and modes in the snapshot ($(grep -c '^ok' "$WORKDIR/e1.log") nodes, $(grep -c '^mode .* derived, ' "$WORKDIR/e1.log") with a mode derived from the ACL)"
fi

# compare_restore NAME TARGET: TARGET holds a restored copy of the share.
compare_restore() {
	local check=$1 copy=$2
	meta "$copy/src" >"$WORKDIR/$check.src"
	{
		acl_of "$copy"
		stat -c '%F %a %u %g' "$copy"
	} >"$WORKDIR/$check.root"
	if diff -u "$WORKDIR/golden.src" "$WORKDIR/$check.src" >"$WORKDIR/$check.diff" &&
		diff -u "$WORKDIR/golden.root" "$WORKDIR/$check.root" >>"$WORKDIR/$check.diff"; then
		pass "$check restored metadata identical ($(grep -c '^== ' "$WORKDIR/golden.src") paths + share root)"
	else
		fail "$check restored metadata differs, see $WORKDIR/$check.diff"
	fi
}

# restore_ok LOG: exit status 0 checked by the caller, no warning or error lines.
restore_ok() {
	! grep -Eiq '^(warning|error|ignoring)' "$1"
}

# E2
if "$FORK" restore "$SNAP" --target "$SHARE/e2" >"$WORKDIR/e2.log" 2>&1 && restore_ok "$WORKDIR/e2.log"; then
	compare_restore E2 "$SHARE/e2/$NAME"
else
	fail "E2 restore reported errors, see $WORKDIR/e2.log"
fi

# E6: upstream restic restores the data but loses the DSM ACLs.
if "$UPSTREAM" restore "$SNAP" --target "$SHARE/e6" >"$WORKDIR/e6.log" 2>&1; then
	warnings=$(grep -c 'unrecognized generic attribute.*synology.archive_bits' "$WORKDIR/e6.log" || true)
	acl=$( (cd "$SHARE/e6/$NAME" && find . -name @eaDir -prune -o \( -type f -o -type d \) -print) | while IFS= read -r p; do
		$ACLTOOL -get-archive "$SHARE/e6/$NAME/$p" | grep -v '^Archive: None' || true
	done | wc -l)
	# The comparison used by E2 and E3 must see the difference.
	if meta "$SHARE/e6/$NAME/src" | diff -q "$WORKDIR/golden.src" - >/dev/null; then
		fail "E6 the metadata comparison does not see the stripped ACLs"
	fi
	if [ "$warnings" -eq 1 ] && [ "$acl" -eq 0 ]; then
		pass "E6 upstream restore: every path in Linux mode, 1 warning"
	else
		fail "E6 upstream restore: $acl paths with ACL bits, $warnings warnings, see $WORKDIR/e6.log"
	fi
else
	fail "E6 upstream restore failed, see $WORKDIR/e6.log"
fi

# E4: below a Linux-mode folder the inherited entries come from that folder.
mkdir "$SHARE/e4"
chmod 0755 "$SHARE/e4"
if "$FORK" restore "$SNAP:$NAME/src" --include /inherit_own --target "$SHARE/e4" >"$WORKDIR/e4.log" 2>&1 &&
	restore_ok "$WORKDIR/e4.log"; then
	e4_bad=0
	for p in inherit_own inherit_own/file inherit_own/plain; do
		want=$(expected_bits "$SRC/$p")
		got=$(expected_bits "$SHARE/e4/$p")
		own_want=$($ACLTOOL -getace "$SRC/$p" | grep '(level:0)' || true)
		own_got=$($ACLTOOL -getace "$SHARE/e4/$p" | grep '(level:0)' || true)
		if [ "$want" != "$got" ] || [ "$own_want" != "$own_got" ]; then
			e4_bad=$((e4_bad + 1))
		fi
		{
			echo "== $p bits want $want got $got"
			diff <($ACLTOOL -getace "$SRC/$p") <($ACLTOOL -getace "$SHARE/e4/$p") || true
		} >>"$WORKDIR/e4.diff"
	done
	if [ $e4_bad -eq 0 ]; then
		pass "E4 below a Linux-mode folder: archive bits and own entries kept (inherited entries: $WORKDIR/e4.diff)"
	else
		fail "E4 below a Linux-mode folder: $e4_bad paths differ, see $WORKDIR/e4.diff"
	fi
else
	fail "E4 restore reported errors, see $WORKDIR/e4.log"
fi

# E3: chmod puts the source tree and the share root in Linux mode, then an
# in-place restore must bring everything back.
find "$SRC" ! -type l -exec chmod 0700 {} +
chmod 0700 "$SHARE"
damaged=$( (echo "$SHARE" && find "$SRC" \( -type f -o -type d \)) | while IFS= read -r p; do
	$ACLTOOL -get-archive "$p" | grep -v '^Archive: None' || true
done | wc -l)
[ "$damaged" -eq 0 ] || fail "E3 setup: $damaged paths still have ACL bits after chmod"
if (cd "$PARENT" && "$FORK" restore "$SNAP" --target "$PARENT") >"$WORKDIR/e3.log" 2>&1 && restore_ok "$WORKDIR/e3.log"; then
	compare_restore E3 "$SHARE"
else
	fail "E3 in-place restore reported errors, see $WORKDIR/e3.log"
fi

echo "e2e: $(date '+%F %T') $failures failure(s), logs in $WORKDIR"
[ "$failures" -eq 0 ]
