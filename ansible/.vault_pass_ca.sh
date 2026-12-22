#!/bin/sh
# Fetches the Ansible Vault password of the step-ca secrets (inventories/nas/ca_vault.yml,
# vault id "ca") from 1Password. Workstation only: NEVER add this password to Semaphore's
# Key Store, and it is deliberately not in ansible.cfg's vault_identity_list. Pass
# --vault-id ca@.vault_pass_ca.sh to runs that apply step_ca. See docs/ssh-certificates-runbook.md.
exec op read "op://DevOps/Ansible Vault - step-ca/password" --no-newline
