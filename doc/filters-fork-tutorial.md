# Query log filters fork: rebuild, install, and go back

This tutorial explains how to take a newer AdGuard Home version, add the query log filter changes from this branch on top of it, build a Linux binary, and swap it into an AdGuard Home that runs in a Proxmox VE LXC container.  It ends with how to check the result and how to undo it.

The steps were first done with an x86-64 Debian container that ran the official AdGuard Home release.  Every value that belongs to that setup is listed in [section 1](#1-values-for-your-setup) and written as a `<placeholder>` in the commands.

Contents:

1. [Values for your setup](#1-values-for-your-setup)
2. [What the branch changes](#2-what-the-branch-changes)
3. [Rebuild on a newer upstream version](#3-rebuild-on-a-newer-upstream-version)
4. [Publish the build as a pre-release](#4-publish-the-build-as-a-pre-release)
5. [Install in the Proxmox container](#5-install-in-the-proxmox-container)
6. [Check that it works](#6-check-that-it-works)
7. [Go back to the official version](#7-go-back-to-the-official-version)

## 1. Values for your setup

These are the only values that are specific to one setup.  Find yours before you start.

| Placeholder | What it is | Value used the first time | How to find your own |
| --- | --- | --- | --- |
| `<your-github-user>` | Owner of the fork on GitHub | The fork owner's user name | The part after `github.com/` in your fork's address |
| `<branch>` | Branch with the filter changes | `claude/querylog-combined-filters` | `git branch -r` in your clone |
| `<old-base>` | Upstream commit the branch was built on | Upstream `master` at commit `1ed9855` | `git merge-base upstream/master origin/<branch>` |
| `<upstream-ref>` | Upstream version to build on next | (your choice) | See [3.3](#33-choose-what-to-build-on) |
| `<version>` | Version string baked into the binary | `v0.0.0-<your-github-user>-filters.1+5385313` | You choose it, see [3.6](#36-build-and-package) |
| `<arch>` | CPU architecture of the container | `amd64` | `arch:` in `pct config <CTID>`; `uname -m` prints `x86_64` for `amd64` and `aarch64` for `arm64` |
| `<tag>` | Git tag of the GitHub pre-release | none: the file was copied over SFTP | You choose it, for example `filters-1` |
| `<CTID>` | Proxmox container ID | `100` (example) | `pct list` on the Proxmox host |
| `<storage>` | Storage of the container's disk | `local-lvm` | `rootfs:` in `pct config <CTID>` |
| Install directory | Where AdGuard Home lives in the container | `/opt/AdGuardHome` | `ExecStart` in the check of [5.2](#52-check-the-container) |
| Service name | systemd unit of AdGuard Home | `AdGuardHome` | Same check |
| Snapshot name | Proxmox snapshot taken before the swap | `before_filters` | You choose it |
| Backup directory | Copy of the old binary and config, in the container | `/root/agh-backup` | You choose it |
| Archive name | Package to install | `AdGuardHome_linux_<arch>.tar.gz` | Made by the build |

The install directory, service name and backup directory are written out in full in the commands, because they run inside the container.  If yours differ, change them everywhere in sections 5 to 7.

## 2. What the branch changes

The branch adds an optional `filter` parameter to the query log API (`GET /control/querylog`) and lets the web UI's query log search box send it.  A filter combines conditions with `AND`, `OR`, `NOT` and parentheses, for example:

```none
time:-1h AND domain:ads
client:<a client's IP or name> AND NOT status=whitelisted
(domain:ads OR domain~^tracker\.) AND time:2026-12-01..2026-12-02
```

The full syntax is in the description of the `filter` parameter in `openapi/openapi.yaml`.

Where the code lives:

- `internal/querylog/filterparse.go`: turns the text into a tree of conditions.
- `internal/querylog/filterexpr.go`: the `AND`, `OR` and `NOT` nodes and a fast first check on the raw log line.
- `internal/querylog/filterfields.go`: the fields (`domain`, `client`, `time`, `status` and so on) and how each one matches.
- `internal/querylog/searchparams.go`, `search.go`, `http.go`: read the parameter, apply it together with the old `search` and `response_status` parameters, and stop reading old log files once entries are older than the filter's start time.
- `client_v2/src/helpers/queryLog.ts`, `client_v2/src/stores/queryLogs.ts`: the search box sends its text as `filter` when it looks like a filter (it has a field such as `client:` or an `AND`), and as the old `search` otherwise.
- `client_v2/src/components/QueryLog/blocks/Header/SearchHelp.tsx`: the question mark next to the search box.  It shows the syntax, examples, the operators and every field with its aliases, built from the field list in `queryLog.ts`.
- `client_v2/src/hooks/useOutsideDismiss.ts`, `client_v2/src/common/ui/Tooltip/Tooltip.tsx`: a fix to upstream's tooltips on phones and tablets.  Before it, any touch, even inside an open tooltip, closed it, so a long help could not be scrolled.  This fix is not specific to the filters; if upstream fixes the same bug, keep upstream's version.
- Tests: `internal/querylog/filterexpr_internal_test.go`, `internal/querylog/http_internal_test.go`, `client_v2/src/__tests__/query-log-helpers.test.ts`, `client_v2/src/__tests__/queryLogStore.test.ts`, `client_v2/src/__tests__/query-log-search-help.test.tsx`, and `client_v2/src/__tests__/query-log-filter-fields.test.ts`, which reads the Go files and fails if the web UI's field list no longer matches them.
- Docs: `openapi/openapi.yaml`, `openapi/CHANGELOG.md`, `CHANGELOG.md`, and the search box help texts (`query_log_search_hint` and the `query_log_search_help_*` keys) in `client_v2/src/__locales/en.json`.  Only the English text exists; other languages show the English until they're translated.

### Is anything in the code specific to this setup?

No.  Nothing in the code knows about a network, a machine, a client or a path.  Everything specific to the setup is in the build and install commands, and in the table above.  The `192.168.1.10` and `iPhone` in the search box help and in the docs are generic examples.

The code does make a few fixed choices that you may want to know about or change:

| Choice | Where | Why |
| --- | --- | --- |
| A filter is at most 4096 bytes, 32 levels deep and 64 conditions; a regular expression is at most 1024 bytes | `maxFilterLen`, `maxFilterDepth`, `maxFilterConds` in `filterexpr.go`; `maxFilterRegexpLen` in `filterfields.go` | Stops one request from tying up the server |
| The search stops at entries more than 1 minute older than the filter's start time | `filterOrderSlack` in `searchparams.go` | Log entries are written when the answer is ready, so they are not in strict time order |
| A time without a time zone, such as `2026-12-01`, is in the server's time zone | `filterparse.go` | The server is the container: its time zone comes from `/etc/localtime` inside it |
| The list of field names exists twice | `filterFields` in `filterfields.go` and `QUERY_LOG_FILTER_FIELDS` in `client_v2/src/helpers/queryLog.ts` | The web UI needs it to tell a filter from a plain search and to list the fields in the help.  If you add a field, add it in both places and give it a description in `SearchHelp.tsx` and `en.json`; the web UI tests fail until the lists match |

## 3. Rebuild on a newer upstream version

Do this on any Linux computer (or macOS or WSL), not on the Proxmox host.

### 3.1. Install the tools

| Tool | Why | Check |
| --- | --- | --- |
| `git`, `make`, `bash`, `tar`, `gzip`, `zip`, `sha256sum` | The build and packing scripts call them | `make --version` and so on |
| Go | Builds the server.  Any recent Go works: it downloads the exact version that the `GOTOOLCHAIN` line of the `Makefile` asks for | `go version` |
| Node.js and `npm` | Build the web UI.  Use the version in `NODE_VERSION` in `.github/workflows/workflow.yaml` (24 at the time of writing) | `node --version` |
| `gpg` | `scripts/make/build-release.sh` checks that it exists even when signing is off | `gpg --version` |

### 3.2. Get the code

```sh
git clone https://github.com/<your-github-user>/AdGuardHome.git
cd AdGuardHome
git remote add upstream https://github.com/AdguardTeam/AdGuardHome.git
git fetch upstream --tags
git fetch origin
```

> **Side note: `origin` and `upstream`.**  `origin` is your fork, where you can push.  `upstream` is the official repository, where the new versions come from.  Your fork does not copy new upstream tags by itself, which is why the tags are fetched from `upstream`.

### 3.3. Choose what to build on

You have two choices for `<upstream-ref>`:

- **Upstream `master`** (`upstream/master`), which is what the first build used.  It has the newest code, but it is development code between releases.
- **A release tag**, such as the version you run today.  List them with `git tag --sort=-v:refname | head`.  This is more stable, but releases are made from separate release branches, so the web UI part may not apply.  Check that the tag has the new web UI with `git ls-tree --name-only <upstream-ref> | grep client_v2`.  If it prints nothing, keep the server commits only (see [3.4](#34-re-apply-the-changes)): the `filter` API then works, but the search box doesn't send it.

> **Side note: config schema.**  AdGuard Home stores a `schema_version` in `AdGuardHome.yaml`.  A newer build converts an older config on its first start, and an older build may not read a newer config.  See the version a ref expects with `git show <upstream-ref>:internal/configmigrate/configmigrate.go | grep LastSchemaVersion` (it was 35 for the first build).  This is why section 5 backs up the config.

### 3.4. Re-apply the changes

List the commits that belong to the filters work.  These are the commits on `<branch>` that are not in the upstream code it was built on:

```sh
git log --oneline --reverse <old-base>..origin/<branch>
```

For the first branch this lists three code commits (`querylog`, `openapi`, `client_v2`) and the commit that added this tutorial.

Make a new branch from the new upstream version and copy those same commits onto it, oldest first.  `<old-base>..origin/<branch>` means "the commits after `<old-base>`, up to the end of `<branch>`":

```sh
git switch -c filters-<upstream-ref-name> <upstream-ref>
git cherry-pick <old-base>..origin/<branch>
```

`<upstream-ref-name>` is any short name for the new base, such as the tag.  To keep only the server part, cherry-pick just the `querylog` and `openapi` commits by their IDs from the list above: `git cherry-pick <querylog-commit> <openapi-commit>`.

> **Side note: why a new branch and `cherry-pick` instead of `rebase`?**  Both copy the commits onto a new base.  A new branch leaves the old, working branch as it was, so you can always build the old version again.

If git stops with a conflict, it lists the files.  For each one:

1. Open the file, find the `<<<<<<<`, `=======` and `>>>>>>>` markers, and keep both upstream's new lines and the filter lines.
2. Run `git add <file>`.
3. When all are done, run `git cherry-pick --continue`.

To give up and return to where you started, run `git cherry-pick --abort`.

Where conflicts are likely, and what to do:

- `CHANGELOG.md` and `openapi/CHANGELOG.md`: keep upstream's entries and put the filter entry under the newest heading.
- `client_v2/src/__locales/en.json`: keep upstream's text and the new `query_log_search_hint` and `query_log_search_help_*` texts.
- `internal/querylog/searchparams.go`, `search.go`, `http.go`, `client_v2/src/stores/queryLogs.ts`, `client_v2/src/hooks/useOutsideDismiss.ts`, `client_v2/src/common/ui/Tooltip/Tooltip.tsx`: small edits.  Keep upstream's changes and add the filter lines back.

The new files (`filterparse.go`, `filterexpr.go`, `filterfields.go` and their tests) never conflict, but they may stop compiling if upstream renamed something they use.  The tests in the next step show that.

### 3.5. Run the tests

```sh
make go-deps
make go-test
make js-deps
make js-typecheck js-lint js-test
```

`make go-lint` runs the full Go linters too, but it needs extra tools and network access, so it is optional.

> **Side note: what `make go-deps` and `make js-deps` do.**  They download the Go modules and the web UI packages listed in `go.mod`, `go.sum` and `client_v2/package-lock.json`.  `js-deps` runs `npm ci`, which installs exactly the versions in the lock file.

### 3.6. Build and package

Pick a version string.  Start it with `v0.0.0-` so that it can never look like an official release, and end it with `+` and the commit, so that you always know what was built:

```sh
VERSION="v0.0.0-filters.1+$(git rev-parse --short HEAD)"
rm -rf ./dist
make build-release CHANNEL=development VERSION="$VERSION" SIGN=0 OS=linux ARCH=<arch>
make pack-release SHELL=bash CHANNEL=development VERSION="$VERSION" OS=linux ARCH=<arch>
./dist/AdGuardHome_linux_<arch>/AdGuardHome/AdGuardHome --version
```

To build for more than one architecture, use `ARCH='amd64 arm64'` in both `make` commands.  The last command only works when `<arch>` matches the computer you build on.

The results are in `dist/`:

- `AdGuardHome_linux_<arch>.tar.gz`: the package, with `./AdGuardHome/AdGuardHome` inside, laid out like the official one.
- `checksums.txt`: the SHA-256 sum of each archive.
- `AdGuardHome_frontend.tar.gz` and `version.json`: also made by the script; not needed here.

> **Side notes on the build options.**
>
> - `make build-release` also runs `npm ci` and builds the web UI first, because the web UI is built into the binary.
> - `CHANNEL=development` marks the binary as a development build.  `isUpdateEnabled` in `internal/home/home.go` then turns off the built-in **Update** button and update check.  That is what you want: an update would replace your build with the official one and remove the filters.
> - `VERSION` is set by `-X` linker flags in `scripts/make/go-build.sh`.  Without it, the scripts make a `v0.0.0-dev.N+commit` version.
> - `SIGN=0` skips the GPG signature, which needs AdGuard's private key.
> - `SHELL=bash` is needed for `pack-release` because its script uses `set -o pipefail`, which `dash`, the `/bin/sh` of Debian and Ubuntu, refuses.

### 3.7. Save the branch

```sh
git push -u origin filters-<upstream-ref-name>
```

## 4. Publish the build as a pre-release

This puts the package where the Proxmox host can download it.  Your fork is public, so anyone can download a release from it.

1. On GitHub, open your fork and click **Releases**, then **Draft a new release**.
2. Under **Choose a tag**, type a new tag such as `filters-1` and pick **Create new tag on publish**.
3. Set **Target** to the branch you built.
4. Give it a title, and attach `AdGuardHome_linux_<arch>.tar.gz` and `checksums.txt` from `dist/`.
5. Tick **Set as a pre-release**, then click **Publish release**.

> **Side note: why a pre-release?**  It marks the build as a test version, so it is never shown as your fork's "latest" release.

If you would rather not publish it, copy the two files to the Proxmox host with any SFTP or `scp` client instead, into `/root`.  Some phone SFTP apps rename `AdGuardHome_linux_amd64.tar.gz` to `AdGuardHome_linux_amd64_tar.gz`.  Rename it back with `mv`, or the checksum check fails.

## 5. Install in the Proxmox container

### 5.1. Before you start

Run every command in this section on the **Proxmox host**, as `root`: in the Proxmox web UI, select the node and open **Shell**, or connect over SSH.

> **Side note: host or container?**  The host is the Proxmox machine.  The container (LXC) is a separate small Linux system on it, which runs AdGuard Home.  `pct exec <CTID> -- <command>` runs a command inside the container from the host, and `pct push <CTID> <host-file> <container-file>` copies a file from the host into the container.  So you never need a shell inside the container.

> **Side note: AdGuard Home is your DNS.**  While it is stopped, nothing on your network can look up names, and that may include the Proxmox host itself.  So every step that needs the internet (downloads) comes first, and the stop and start happen in one command.  An SSH session that you opened with the host's IP address stays connected.

Set these once per shell session, with your values from section 1:

```sh
CTID=<CTID>
ARCH=<arch>
OWNER=<your-github-user>
TAG=<tag>
```

### 5.2. Check the container

```sh
pct config "$CTID" | grep -Ei '^(arch|hostname|ostype|rootfs)'
pct exec "$CTID" -- sh -c '
    uname -m
    systemctl list-units --type=service --all | grep -i adguard
    systemctl cat AdGuardHome 2>/dev/null | grep -Ei "ExecStart|User|WorkingDirectory"
    ls -la /opt/AdGuardHome
    /opt/AdGuardHome/AdGuardHome --version
    df -h /root
'
```

Check that:

- `arch` matches `<arch>`.
- `rootfs` is on a storage that supports snapshots, such as `local-lvm` (LVM-thin) or ZFS.
- The service is called `AdGuardHome` and `ExecStart` is `/opt/AdGuardHome/AdGuardHome -s run`.  The official install script uses these.
- `df` shows at least about 100 MB free.

### 5.3. Take a snapshot and back up the binary and config

```sh
pct snapshot "$CTID" before_filters
pct exec "$CTID" -- sh -c '
    mkdir -p /root/agh-backup &&
    cp -a /opt/AdGuardHome/AdGuardHome /opt/AdGuardHome/AdGuardHome.yaml /root/agh-backup/ &&
    ls -la /root/agh-backup
'
```

> **Side note: why both?**  The snapshot saves the whole container as it is now, so you can return to this exact moment.  The backup copy is the quick way back: it restores just the two files that change, and keeps the query log and statistics gathered since.  The config backup matters because the new build may convert `AdGuardHome.yaml` to a newer schema on its first start (see [3.3](#33-choose-what-to-build-on)).

### 5.4. Download, check and copy the new binary

```sh
mkdir -p /root/agh-new && cd /root/agh-new
wget "https://github.com/$OWNER/AdGuardHome/releases/download/$TAG/AdGuardHome_linux_$ARCH.tar.gz"
wget "https://github.com/$OWNER/AdGuardHome/releases/download/$TAG/checksums.txt"
sha256sum -c --ignore-missing checksums.txt
tar -xzf "AdGuardHome_linux_$ARCH.tar.gz"
pct push "$CTID" ./AdGuardHome/AdGuardHome /root/AdGuardHome.new --perms 755
pct exec "$CTID" -- /root/AdGuardHome.new --version
```

If you copied the files with SFTP instead, skip the two `wget` lines and run the rest from the folder you copied them to.

`sha256sum` must print `OK`, and the last command must print your `<version>`.  Stop here if either doesn't.

> **Side note: why the checksum?**  It proves that the file on the host is byte for byte the file you built.  A broken download or a renamed upload shows up here, not as a dead DNS server.

### 5.5. Swap the binary

This is the only step that stops DNS, for a few seconds:

```sh
pct exec "$CTID" -- sh -c '
    systemctl stop AdGuardHome
    cp /root/AdGuardHome.new /opt/AdGuardHome/AdGuardHome
    systemctl start AdGuardHome
    sleep 5
    systemctl is-active AdGuardHome
    /opt/AdGuardHome/AdGuardHome --version
'
```

It should print `active` and your `<version>`.

> **Side note: why one command, and no `&&`?**  Your connection doesn't depend on DNS, but separate commands give you time to get distracted while DNS is down.  The lines are not joined with `&&`, so `systemctl start` runs even if the copy fails, and AdGuard Home comes back either way.  The binary can't be replaced while it runs, which is why the service is stopped first.

## 6. Check that it works

1. Open the AdGuard Home web UI.  The version at the bottom of the page shows your `<version>`.
2. Open **Query Log** and type a filter in the search box, such as `time:-1h AND domain:google`.  Only matching entries from the last hour appear.
3. Type a plain word such as `google`: it still searches as before.
4. Type an unfinished filter, such as `domain:ads AND`.  An error message names the position of the mistake.

To see whether the config was converted, run:

```sh
pct exec "$CTID" -- grep schema_version /opt/AdGuardHome/AdGuardHome.yaml
```

When you are happy with the new version, delete the snapshot.  On LVM-thin it uses more space the more the container changes:

```sh
pct delsnapshot "$CTID" before_filters
```

## 7. Go back to the official version

**Quick way back**: restore the old binary and config, and keep the query log and statistics gathered since:

```sh
pct exec "$CTID" -- sh -c '
    systemctl stop AdGuardHome
    cp -a /root/agh-backup/AdGuardHome /root/agh-backup/AdGuardHome.yaml /opt/AdGuardHome/
    systemctl start AdGuardHome
    sleep 5
    systemctl is-active AdGuardHome
    /opt/AdGuardHome/AdGuardHome --version
'
```

Restore the config together with the binary.  The old binary may not read a config that the new one converted.  Settings that you changed after the swap are lost.

**Full way back**: return the whole container to the moment of the snapshot.  Everything since then is lost, query log included:

```sh
pct stop "$CTID" && pct rollback "$CTID" before_filters && pct start "$CTID"
```

After either way back, the official binary's **Update** button works again, and installing an official update also removes the filters.
