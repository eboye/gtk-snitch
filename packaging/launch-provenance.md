# Native helper launch provenance

GTKSnitch’s optional launch observer lets a host administrator verify that a
live process was created directly by a particular measured executable and
then ran a particular measured helper as its first successful exec. It works
outside package deployments and systemd scopes. The verifier compares the
two recorded SHA-256 fs-verity digests with independently trusted reference
digests supplied by the administrator.

This is a point-in-time diagnostic for one non-root host UID. The observer
checks that the real and effective UID match the selected account at creation
and exec. Both processes must exec under observation. It records the actual
creator at fork, so a changed wait parent or the creator’s exit does not
erase the relationship. The initial exec input, committed executable, and
running executable must identify the same file. A subsequent successful exec
invalidates the helper’s launch proof, including a re-exec of the same file
or an exec by another thread in the helper. A failed exec leaves the earlier
running image and its launch proof intact.

The observation covers executable files. Libraries, injected or dynamically
loaded code, scripts and data opened after exec, and the launcher’s intent
are outside its scope. A shebang exec has different input and interpreter
files and yields no proof. Explicitly executing an interpreter can identify
the interpreter binary only. The observer reports launch evidence for one
task instance. The optional host TLS relay can require this evidence along
with its proof of the exact TCP connection and its caller. [Native helper route policy](tls-relay.md#native-helper-launch-proof)

## Build and run

Build from the repository with a C compiler, Clang with the BPF backend,
Linux UAPI headers, pkg-config and modern libbpf development headers and
libraries. The host kernel needs BPF LSM enabled, kernel BTF exposed in
`/sys/kernel/btf/vmlinux`, BPF task storage, pidfds, and the BPF fs-verity
measurement function. Install on the host only when the optional diagnostic
is needed. The desktop app and Flatpak can run independently.

```sh
launch_build_dir="$(mktemp -d)"
packaging/build-launch-provenance "$launch_build_dir"
sudo install -D -m 0755 "$launch_build_dir/gtksnitch-launch-provenance" \
    /usr/local/libexec/gtksnitch-launch-provenance
sudo install -D -m 0644 "$launch_build_dir/launch-provenance.bpf.o" \
    /usr/local/libexec/launch-provenance.bpf.o
sudo install -d -m 0700 /run/gtksnitch-launch-provenance
sudo /usr/local/libexec/gtksnitch-launch-provenance observe \
    /run/gtksnitch-launch-provenance "$(id -u)" \
    /usr/local/libexec/launch-provenance.bpf.o
```

Use the host’s initial user and PID namespaces. Wait for the observer’s
readiness message in the foreground, then start the launcher normally from
the selected desktop account. The observer uses an administrator-only
Unix socket in the root-owned runtime directory. It keeps the task records
in private kernel maps. Stopping the process closes the hooks and discards
their evidence. After an abrupt stop, remove `observer.sock` from the
private runtime directory before restarting once the original observer
has exited. A restarted observer requires fresh launches.

Obtain the approved reference digests from a trusted deployment or catalogue.
For an independently trusted, verity-enabled file, `fsverity measure FILE`
returns the algorithm and digest enforced by the kernel. Pass the 64
hexadecimal digits for each SHA-256 fs-verity digest. A digest from an
unverified path supplies no independent approval. [Linux fs-verity documentation](https://docs.kernel.org/filesystems/fsverity.html)

```sh
sudo /usr/local/libexec/gtksnitch-launch-provenance verify \
    /run/gtksnitch-launch-provenance "$helper_pid" \
    "$launcher_digest" "$helper_digest"
```

The verifier opens the supplied PID as a pidfd, sends it to the observer and
checks that the task stays alive through the lookup. A successful query
returns exit status 0 and prints the helper PID, host UID, actual creator PID,
and wait-parent PID at creation. Status 1 means there is no matching live
proof. Status 2 indicates invalid input, insufficient privilege, an
unavailable observer, or a runtime error. The result describes the sampled
task. A later operation needs its own association with the task.

## Offline fixture

On an x86-64 build host with the dependencies above plus QEMU, cpio, gzip and
e2fsprogs, run this against a kernel with the listed capabilities and built-in
support for virtio block devices and ext4.

```sh
tests/run-launch-provenance-vm /path/to/vmlinuz
```

The test boots with networking disabled and makes a disposable
verity-enabled ext4 disk. It builds and exercises the packaged diagnostic
as root in the guest and launches fixtures as ordinary accounts. It compares
against independent `FS_IOC_MEASURE_VERITY` results, including reparenting,
`CLONE_PARENT`, worker-thread creation, `posix_spawn`, descriptor-based exec,
failed and repeated exec, shebangs, pathname replacement and restart.
