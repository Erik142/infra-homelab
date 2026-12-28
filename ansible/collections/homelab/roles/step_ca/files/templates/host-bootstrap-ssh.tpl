{{- /* JWK host bootstrap provisioner (FR-56, BR-03, BR-05). Managed by Ansible (step_ca role).
       Host certificates only; every requested principal must belong to one host's
       connection names (HostGroups: one list per host, trailing-dot and IP names included),
       so one certificate never names two hosts. */ -}}
{{- if ne .Type "host" }}{{ fail "bootstrap provisioner: only host certificates" }}{{ end -}}
{{- if not .HostGroups }}{{ fail "bootstrap provisioner: no host names configured" }}{{ end -}}
{{- if not .Principals }}{{ fail "bootstrap provisioner: no principals" }}{{ end -}}
{{- $known := list -}}
{{- range $.HostGroups }}{{ $known = concat $known . }}{{ end -}}
{{- range .Principals }}{{ if not (has . $known) }}{{ fail (printf "bootstrap provisioner: principal %q not allowed" .) }}{{ end }}{{ end -}}
{{- $oneHost := false -}}
{{- range $.HostGroups }}{{ $group := . }}{{ $all := true }}{{ range $.Principals }}{{ if not (has . $group) }}{{ $all = false }}{{ end }}{{ end }}{{ if $all }}{{ $oneHost = true }}{{ end }}{{ end -}}
{{- if not $oneHost }}{{ fail "bootstrap provisioner: principals of more than one host" }}{{ end -}}
{
  "type": "host",
  "keyId": {{ toJson .KeyID }},
  "principals": {{ toJson .Principals }}
}
