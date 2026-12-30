#!/bin/sh
# Spectranox Security OS installer: the user name typed for the new account must not be one
# the copied system already uses (ollama, postgres, lightdm, redis ...). The installer itself
# refuses only Debian's reserved names; with another existing name its next step
# (06user-setup) would give that service account the password and make no new account.
# Runs before 06user-setup (finish-install.d order), when the system is copied to /target.
# Each round shows the note and asks for the name again, and for the name only; nothing
# repeats without the user.
. /usr/share/debconf/confmodule
db_get passwd/make-user
[ "$RET" = true ] || exit 0
# The installer's own account step (user-setup) asks for the name; without it no account is made.
[ -r /usr/lib/user-setup/functions.sh ] && command -v user-setup-ask >/dev/null 2>&1 || exit 0
ROOT=/target
. /usr/lib/user-setup/functions.sh
# The copied system already has an ordinary account (an id from 1000 to 59999): the installer
# then asks for no name and makes no account, so there is nothing to refuse.
is_system_user && exit 0

taken () {
	[ -n "$1" ] && cut -d: -f1 /target/etc/passwd /target/etc/group 2>/dev/null | grep -qxF -- "$1"
}

# What was typed for the full name and the password stays: the installer marks no answer as
# seen, so its account step would ask for all of them again. They count as seen while the
# name is asked, and are put back as they were.
KEPT="passwd/user-fullname passwd/user-password passwd/user-password-again"

while db_get passwd/username && taken "$RET"; do
	name="$RET"
	db_subst passwd/username-reserved USERNAME "$name"
	db_fset passwd/username-reserved seen false
	if ! db_input critical passwd/username-reserved; then
		# Nothing can be shown here, so nobody can be asked: no account is made with a name
		# the system already uses (that account would get the password).
		echo "spectranox: the user name $name is taken and could not be asked again: no account is made" >&2
		db_set passwd/make-user false
		exit 0
	fi
	db_go || true
	were=
	for q in $KEPT; do
		if db_fget "$q" seen && [ "$RET" = true ]; then were="$were true"; else were="$were false"; fi
		db_fset "$q" seen true
	done
	db_fset passwd/username seen false
	user-setup-ask /target || true
	set -- $were
	for q in $KEPT; do
		db_fset "$q" seen "$1"
		shift
	done
	db_get passwd/make-user
	[ "$RET" = true ] || exit 0
done
exit 0
