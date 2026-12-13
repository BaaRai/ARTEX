# Optional Linux private directory

For operators who keep original files separate from material shared with
ordinary users, `hostprivate` manages one empty root-owned directory
(`/var/lib/host-private`, mode `0700`). It has no application hooks. Building
or testing this package does not install a rule, move data or restart services.

## Build and test

From a trusted checkout on Linux with the project's Go version:

```sh
go test -race ./hardening/hostprivate
go build -trimpath -o hostprivate ./hardening/hostprivate
```

Tests use temporary directories and a substitute for the tmpfiles invocation.
The CLI always uses the fixed host paths. Installation requires root and
`/usr/bin/systemd-tmpfiles`. Keep the binary in a trusted location.

## Install and verify

```sh
sudo ./hostprivate install
sudo ./hostprivate check
./hostprivate probe
```

Installation writes only the directory and its persistence rule in
`/etc/tmpfiles.d/host-private.conf`, plus a lock in `/run`. It keeps the
original standalone utility's rule bytes for compatibility. The tool checks
the parent directories, ownership, permissions, file type, rule contents and
conflicting rules. An exact repeat is a no-op. A partial installation, a
different entry or an operation already in progress returns an error.
Administrators should inspect that state before making changes.

Run `probe` as the intended ordinary reader. It checks the configuration,
attempts to traverse the directory and requires a permission denial, then
rechecks the configuration. It never lists or opens private files.
A successful `check` confirms configuration only. Keep the timestamped
results of both operations and repeat them after configuration changes.

## Remove

```sh
sudo ./hostprivate remove
```

Removal refuses a non-empty directory. The lock file stays until reboot to
serialize cooperating administrators. The tool has no background monitor.
A successful probe applies only to that reader and access path at that time.
It does not revoke existing handles, protect copies elsewhere, restrict
privileged processes or distinguish programs sharing the same user account.
