#!/usr/bin/env bash
# Provisions the AD objects that tests/integration/test_ldap_ad_live.py expects,
# via `samba-tool` on a Samba Active Directory domain controller.
#
# Run this *inside* the DC container (it needs `samba-tool` and the running
# domain's private dir), e.g.:
#
#   docker exec <container> bash -s < tests/integration/ad/provision.sh
#
# or, if you mounted the repo into the container:
#
#   docker exec <container> bash /path/to/provision.sh
#
# Safe to re-run: each step is wrapped so an "already exists" error from a
# previous run doesn't stop the script.
set -u

run() {
    echo "+ $*"
    "$@" || echo "  (ignoring failure above, probably already provisioned)"
}

# --- Users -------------------------------------------------------------
# ad-direct-user:   member of dagster-admins only (direct membership)
# ad-nested-user:   member of dagster-admins only, which is itself a member of
#                   dagster-admins-parent (two-level nested membership)
# ad-plain-user:    no explicit group membership at all; only the AD *primary*
#                   group ("Domain Users") applies
run samba-tool user create ad-direct-user 'TestPass123!'
run samba-tool user create ad-nested-user 'TestPass123!'
run samba-tool user create ad-plain-user 'TestPass123!'

# --- Groups --------------------------------------------------------------
run samba-tool group add dagster-admins
run samba-tool group add dagster-admins-parent

# --- Memberships -----------------------------------------------------------
run samba-tool group addmembers dagster-admins ad-direct-user,ad-nested-user
run samba-tool group addmembers dagster-admins-parent dagster-admins

echo "Done. AD objects:"
samba-tool user list
samba-tool group list
samba-tool group listmembers dagster-admins
samba-tool group listmembers dagster-admins-parent
