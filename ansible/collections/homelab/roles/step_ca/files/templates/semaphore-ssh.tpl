{{- /* JWK Semaphore provisioner (FR-10..12). Managed by Ansible (step_ca role).
       Type, key ID, principal and source-address are fixed; request values are ignored. */ -}}
{{- if not .SemaphorePrincipal }}{{ fail "semaphore provisioner: no principal configured" }}{{ end -}}
{{- if not .SemaphoreSourceAddress }}{{ fail "semaphore provisioner: no source-address configured" }}{{ end -}}
{{- if ne .Type "user" }}{{ fail "semaphore provisioner: only user certificates" }}{{ end -}}
{
  "type": "user",
  "keyId": {{ toJson .SemaphoreKeyID }},
  "principals": [{{ toJson .SemaphorePrincipal }}],
  "criticalOptions": {"source-address": {{ toJson .SemaphoreSourceAddress }}},
  "extensions": {"permit-pty": ""}
}
