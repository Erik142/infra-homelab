{{- /* OIDC owner provisioner (FR-06..09, FR-49, FR-55). Managed by Ansible (step_ca role).
       Every certificate value comes from templateData in ca.json; request values
       (principals, key ID) are ignored. A missing templateData value fails closed. */ -}}
{{- if not .OwnerSubject }}{{ fail "owner provisioner: no owner subject configured" }}{{ end -}}
{{- if not .OwnerSourceAddress }}{{ fail "owner provisioner: no source-address configured" }}{{ end -}}
{{- if ne (printf "%v" .Token.sub) .OwnerSubject }}{{ fail "owner provisioner: token subject is not the owner" }}{{ end -}}
{{- if ne (printf "%v" .Token.email_verified) "true" }}{{ fail "owner provisioner: email_verified is not true" }}{{ end -}}
{{- if ne (printf "%v" .Token.email) .OwnerEmail }}{{ fail "owner provisioner: token email is not the owner's" }}{{ end -}}
{{- if ne .Type "user" }}{{ fail "owner provisioner: only user certificates" }}{{ end -}}
{
  "type": "user",
  "keyId": {{ toJson .OwnerEmail }},
  "principals": [{{ toJson .OwnerPrincipal }}],
  "criticalOptions": {"source-address": {{ toJson .OwnerSourceAddress }}},
  "extensions": {"permit-pty": "", "permit-user-rc": ""}
}
