# yamato

**A firmware emulation workbench for reverse engineering.** It boots router firmware, keeps its services alive and gives you a place to debug them.
Especially since FirmAE is slow and has almost no tools in it.
Runs directly on Ubuntu 24.04 (WSL2 or a plain machine): no Docker, no root for daily use. Python for the high-level logic, Rust for the low-level IO.

Supports `armel`, `mipseb`, and `mipsel`. The guest boots once and stays up until you stop it, snapshots save/load in a few seconds, and busybox (all applets), `strace`, and `gdbserver` are on `PATH` inside.

Tested on D-Link DIR-868L (`armel`), TP-Link Archer C7 v5 (`mipseb`), and Asus RT-N66U (`mipsel`). All three boot to their web UI (HTTP 200) and attach in `pwndbg`.

## Install

Ubuntu 24.04 (native or WSL2):

```bash
./bootstrap.sh apt-run    # asks for sudo once
./bootstrap.sh setup
```

`setup` puts everything under `~/yamato-data` (override with `YAMATO_HOME`) and leaves system Python, cargo, and `~/.gdbinit` alone. For offline installs, drop the files listed in `downloads.tsv` into `downloads/` first.

The first `setup` builds three kernels and three musl toolboxes (~15 min). Re-running it after code changes takes ~20s.

Add to `~/.bashrc`:

```bash
export PATH="$HOME/yamato-data/venv/bin:$HOME/yamato-data/bin:$PATH"
```

Check the setup with `yamato env`.

`yamato gdb` uses your existing `pwndbg` if installed, otherwise falls back to `gdb-multiarch`.

## Usage

```bash
yamato run --name dir868l downloads/DIR-868L_fw_revB_2-05b02_eu_multi_20161117.zip
```

```text
==> importing DIR-868L_fw_revB_2-05b02_eu_multi_20161117.zip (13.0 MB) as dir868l
==> unpacking archives
==> extracting 1 files (unblob)
  √ root filesystem: unpacked/0_firmware_DIR-868L_.../...squashfs_v4_le_extract
==> copying rootfs
  √ 2328 files, 34.5 MB, 10 unblob leftovers removed
==> detecting architecture
  √ armel (ARM 32-bit LE, uClibc, float ABI unknown), rcS init, 6s
==> building disk image (2328 files, 34.5 MB)
==> building initramfs (armel toolbox)
==> starting qemu
  √ guest ready in 4.8s
  boot plan: run: /etc/init.d/rcS
boot plan done
  33 processes up, last: httpd,mDNSResponderPosix
==> checking services
  √ 14 daemons up
  not in inventory: gpiod servd udevd
  1 not running: telnetd
  died after start: ntpclient (22s)
==> forwarding ports
  http://127.0.0.1:8081 → 192.168.0.1:80  HTTP 200 OK: D-LINK
  127.0.0.1:8181 → 192.168.0.1:8181  open
  127.0.0.1:8055 → 192.168.7.1:53  open
  127.0.0.1:8182 → 192.168.0.1:8182  open
```

A full `yamato run` takes ~1.5-3 min, mostly spent running the firmware's own init scripts under TCG. Pass `--no-audit` to skip waiting and run `yamato repair` later.

The guest keeps running after `run`:

```bash
yamato shell                    # guest shell (Ctrl-] to leave)
yamato exec ls -la /etc         # run one command (-t SECS, -w DIR)
yamato put exploit /tmp/exp     # copy file in
yamato get /etc/passwd          # copy file out (stdout if no local path)
yamato ps                       # guest processes
yamato gdb httpd                # attach pwndbg
yamato snapshot save clean      # snapshot disk + RAM
yamato stop
```

Pass `-p NAME` before the subcommand to pick a project (prefix match works, e.g. `yamato -p dir868 exec ps`). Without `-p`, yamato uses the project for the current directory or the last one used. `yamato ls` lists projects.

## Debugging

```bash
yamato gdb httpd
yamato gdb httpd --start -ex 'b main'
yamato gdb /usr/sbin/httpd --start
yamato gdb httpd --batch -ex bt
yamato gdb --kernel
```

Takes a daemon name, PID, or guest path. `--start` runs the binary under `gdbserver` stopped at the first instruction. Extra flags are passed straight to gdb. Quitting gdb detaches and leaves the target running.

## Services and patches

`yamato run` reads the boot scripts for expected daemons, applies basic auto-fixes, and forwards listening ports. When a daemon won't come up, `yamato doctor <name>` checks its binary/libraries, logs, unset NVRAM reads, and runs a short `strace`.

```bash
yamato services
yamato services start|stop|restart|logs NAME
yamato services ignore NAME
yamato doctor httpd
yamato repair --reboot
```

Patches live in `project.yaml` and are replayed at boot without touching the firmware image:

```bash
yamato patch nvram KEY VALUE                    # --keep stops firmware from resetting it at boot
yamato patch --unset nvram KEY                  # reads as NULL instead of ""
yamato patch file GUESTPATH                     # edits in $EDITOR (or --from HOSTFILE, -m MODE)
yamato patch device GUESTPATH c|b MAJOR MINOR
yamato patch stub GUESTPATH RULE...             # fake open/ioctl; rule syntax in guest/stubs.conf
yamato patch --phase pre|post command CMD
yamato patch service NAME STARTCMD

yamato patches
yamato unpatch p003                             # --reboot to apply immediately
```

`yamato nvram [list | get KEY | set KEY VALUE | del KEY]` reads or edits NVRAM live (`set` records a patch, `del` removes it).

## Snapshots

```bash
yamato snapshot save NAME
yamato snapshot load NAME
yamato snapshot del NAME
yamato snapshot list
```

`load` restores processes, files, and port forwards in ~1-3s. `yamato reset` wipes guest writes and snapshots and boots clean (pass `--no-start` to leave it stopped).

## Other commands

```bash
yamato ls                             # list projects
yamato info                           # arch, state, ports, patches
yamato console                        # serial console
yamato logs [-f]                      # serial log
yamato port [add HOST:GUEST | del HOST]
yamato reboot                         # reboot firmware without stopping QEMU
```

Common `yamato run` flags: `--fresh` (drop guest writes), `--mem MB`, `--smp CPUS` (only `armel` benefits), `--timeout SECS`, `--nvtrace 1|k1,k2|off` (log NVRAM writes to `/yamato/log/nvram.log`). Run `yamato -h` or `yamato <cmd> -h` for the rest.
