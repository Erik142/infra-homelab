#!/bin/sh
# Lint and syntax-check the homelab collection. Used locally and by the CI lint job.
#
# Never touches 1Password: ansible.cfg loads every vault_identity_list script at
# startup, so a plain `ansible-lint` would call `op` four times per run. The env
# overrides below replace the vault config for this process tree only.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"

dummy=$(mktemp)
trap 'rm -f "$dummy"' EXIT
echo "ci-cannot-decrypt-this-is-expected" > "$dummy"
export ANSIBLE_VAULT_PASSWORD_FILE="$dummy"
# One dummy identity, not an empty list: an empty entry makes Ansible read the repo
# root as a password file.
export ANSIBLE_VAULT_IDENTITY_LIST="lint@$dummy"

# Third-party collections. Without --force, ansible-galaxy does not contact Galaxy when
# the installed copies already satisfy requirements.yml.
ansible-galaxy collection install -r requirements.yml -p collections >/dev/null

# Always refresh the installed copy of the homelab collection: lint and the syntax checks
# read it, and a stale copy (CI caches it, keyed on galaxy.yml and the requirements only)
# would test old roles. Offline, no dependencies.
ansible-galaxy collection install ./collections/homelab -p collections --force --no-deps >/dev/null

yamllint -s collections/homelab
ansible-lint collections/homelab

# Every role has a molecule scenario or a recorded exclusion (see coverage.yml).
python3 collections/homelab/extensions/molecule/check_coverage.py

for playbook in collections/homelab/playbooks/*.yml; do
	host=$(basename "$playbook" .yml)
	ansible-playbook "$playbook" -i "inventories/$host/hosts.yml" --syntax-check >/dev/null
	echo "syntax ok: $playbook"
done

# Script unit tests (scripts/tests/test_*.py; stdlib + PyYAML, ssh-keygen).
python3 -m unittest discover -s scripts/tests
