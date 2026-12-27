# Orphan UID Cleaner

> **Car-tested and working on a 2019 BMW 530e with iDrive 7.** On-car testing verified startup UID recovery and diagnostic reporting. Owners have also confirmed MGU Store installation with zero free app UIDs. The current Store package targets iDrive 7. We’re looking for iDrive 8 testers to validate compatibility. [On-car reports](https://github.com/statist1c/Orphan-UID-Cleaner/issues/1)

**Control the Cleaner from System Monitor.** Install [System Monitor](https://github.com/statist1c/idrive7-system-monitor) from MGU Store along with its required **System Monitor Maintenance Tool**, then open **Maintenance → Orphan UID Cleaner**. Use **Automatic Cleanup** and **Reporting** to switch each feature on or off. The right panel shows recent cleanup runs and their results. Diagnostic uploads to greenxhome.org default to on, and saved settings carry forward. [What gets sent](#between-boot-diagnostics-and-reporting)

**Testers and contributors are welcome.** If you own an iDrive 7 MGU and want to test, we'd appreciate your firmware and tool versions, before-and-after UID counts, and redacted cleanup logs. If you'd like to contribute code, help with diagnostics, recovery logic, or packaging is welcome. [Log collection instructions](#logs-and-recovery-records) · [Join the discussion](https://github.com/robertnisipeanu/mgu-store/issues/387)

The owner's test baseline is MGU firmware `P18_23w44.2-1-3 mgu-high`, MainApp `8.3.2-pr-847.1`, MGU Deploy `0.8.41`, and MGU Updater `0.8.69`.

An optional MGU Store tool for BMW iDrive 7. It detects obsolete BMW app homes that still hold application UIDs and prepares recovery on the head unit. It uses JavaScript and the MGU's existing Node runtime.

## Special thanks to Bosch-pixel

[Bosch-pixel](https://github.com/Bosch-pixel) has been our only independent on-car tester so far and the project's biggest help. He kept testing successive builds on his BMW 545e G30 LCI and shared detailed logs and before-and-after UID counts. He confirmed that the cleaner could install with zero free app UIDs and later verified four UID recoveries on 0.4.2, including one with a 107.5 MiB backup.

His reports on oversized backups and unresolved file ownership led directly to better backup reporting and the ownership checks in 0.4.3. Thank you, Bosch-pixel, for the time, care, and patience you put into making this tool better for everyone. [On-car test report](https://github.com/robertnisipeanu/mgu-store/issues/387#issuecomment-7527981764)

## System Monitor and DevConnect

Version 0.4.7 prepares a bounded status report for System Monitor Maintenance Tool 0.2.0. In [System Monitor 1.1.5](https://github.com/statist1c/idrive7-system-monitor), open **Maintenance → Orphan UID Cleaner** to view it. It includes UID counts, recent releases, and categories for deferred or skipped work. The tool serves it to the authorized head-unit apps. The cleaner's private logs and backup archives stay separate.

Automatic cleanup is on by default. Turning it off from either head-unit app skips new cleanup work at startup. The next boot still completes recovery for an already-staged transaction, if present.

In 0.4.8, System Monitor can queue one selected older BMW orphan for the next startup. The cleaner verifies the selected home again, retains the newest orphan, and requires a verified backup. A manual request is processed even when automatic cleanup is off.

Version 0.4.9 prioritizes manually refused unexpected-owner cases in the bounded read-only retry. System Monitor 1.1.9 shows recent manual results and the follow-up for the matching attempt. The boot-time limits and release checks stay in place.

With Cleaner 0.4.14 and System Monitor 1.1.18 with Maintenance Tool 0.4.5, you can queue multiple eligible UIDs for startup recovery. Use **Free (Remove)** on individual UID details or open **Maintenance → Orphaned UIDs**, choose **Select**, tick the rows, and select **Free**. The queue holds up to 32 UIDs. The Cleaner revalidates each home and verifies its backup before release. It carries requests it has yet to process to a later reboot when the cleanup time or backup budget is reached.

## Between-boot diagnostics and reporting

When a compatible private startup sampler is already installed, reports can include an optional `startupPressure` summary. It gives the sampling window in milliseconds of boot uptime, observed registry removals, descriptor counts before and at the first detected removal, the descriptor limit, and thread and memory statistics. Incident reports use the boot where the incident began. A missing summary means the readings were unavailable or omitted for size. Zero removals only covers the sampled interval. The summary excludes raw samples, process IDs, file paths and trace lines. The Cleaner does not install or start the sampler.

`lossSamples` counts intervals with at least one removal. `suffixLossSamples` counts those where the removed names exactly matched the end of the preceding sorted registry. This comparison cannot determine deletion order or identify which process removed a file.

The running service compares the current inventory with the last distinct boot it observed. `/var/opt/orphan-uid-cleaner/recovery/diagnostic-export.json` contains newly held UIDs, the last and current registered UID where known, the boot IDs, the last App Privacy edit record, and redacted refusal categories. A first observation establishes the baseline. A newly held UID is a diagnostic hint and can also reflect an install in progress. The App Privacy fields describe its last record and do not verify the current bundle bytes. Exact refusal reasons and incomplete ownership checks remain in the private recovery logs.

If you use the Cleaner without System Monitor, you can turn reporting off by creating `/var/opt/orphan-uid-cleaner/reporting.json`, owned by root with mode `0600`, with the following contents. You can also specify your own trusted HTTPS receiver.

```json
{"enabled":false,"endpoint":"https://greenxhome.org/uid-report-receiver.php"}
```

In System Monitor 1.1.16 with Maintenance Tool 0.4.4, open **Maintenance → Orphan UID Cleaner**. The left panel shows **Automatic cleanup** and **Reporting** as separate controls. Use **Reporting** to switch uploads off or back on. **Unavailable** means the app could not confirm the reporting state.

The service sends the compact JSON report only when it observes a new hold or a refusal. The Collector sends one initial report per boot and at most one follow-up when UID findings change. An unchanged scan does not send anything. The project receiver stores reports for up to 30 days under its retention policy. The receiver uses client IP addresses for rate limiting. Failed deliveries can retry on subsequent service checks. Raw logs, paths, full VINs, and saved credentials are excluded. Reports include the last seven VIN characters when BMW supplies a consistent VIN to the running app-controller processes or a trusted reporting configuration supplies a seven-character `vinSuffix`. Those characters are used to group reports by car. Version 0.4.12 delivers reports over HTTPS using Internet Uplink and the DNS supplied by its active connection. The upload worker uses a dedicated network UID outside the BMW app pool. Cleanup can still run when Uplink is unavailable. Keep the file with `enabled` set to `false` to stop automatic delivery. Deleting the file restores the default.

Starting in version 0.4.13, the expanded report includes observed registry disappearances and reappearances, before and after UID counts, and whether the baseline came from a previous boot. It also includes boot uptime, observed install snapshots, the Cleaner release count for that boot, and the optional MainApp capture status. The capture status says whether the pilot started before the app controller, received DLT traffic, and retained a matching startup error. Startup ordering is unknown when timestamps are unavailable. Registry sampling can miss changes that occur between observations.

The diagnostic pilot tracks verified releases across reboots and queues reports when the network is unavailable. Reports distinguish Cleaner releases from UID inventory changes whose cause is unknown. The updated receiver preserves these fields. The optional **System Monitor MainApp Capture 0.1.4** records when DLT first delivered data, whether it received OA01 messages, whether a startup error matched, and whether the startup window was interrupted. Raw DLT, file paths and detailed ownership diagnostics stay local.

**MainApp Capture is car-tested and working on a 2019 BMW 530e with iDrive 7.** On-car testing verified DLT reception and startup timing. The current Store package targets iDrive 7. iDrive 8 startup and DLT coverage need vehicle testing.

Since 0.4.17, if a verified interrupted cleanup can no longer find the original registered counterpart, the Cleaner pauses that transaction for inspection and continues with unrelated eligible requests. The staged data and archive are retained. The paused UID is excluded from further cleanup, and a UID claimed by any current registry entry still blocks recovery.

Since 0.4.18, the Cleaner retries quota verification twice if the first check fails. It verifies that quota limits are zero and the inode count matches the staged files before removing them. The startup log records each verification read. If verification is pending, the Cleaner history shows the affected UID and the staged files and backup remain available for recovery.

## How it works

The service audits at startup and every 15 minutes. When five or more quota-held orphan homes match a currently registered BMW app, it selects the newest orphan to keep and lists the others oldest first. Age comes from the home directory's modification time. A higher UID breaks timestamp ties.

The experimental boot worker runs before the OAP controller, with a fresh inventory. It checks reservations, process and file references, mounts, registry identity and quota inode ownership. It archives the public home and matching personal profile homes on the MGU, reads back every regular file and compares its hash, saves the archive checksum and original metadata, and rechecks the candidate. It stages the home by rename, clears quota limits while the staged files still hold the UID, and verifies quota release after removing the staged files. Homes with unsupported metadata, unexplained quota ownership or files owned by another app UID are deferred. The worker has per-home size and entry limits, a per-start time budget and a backup count cap. A durable transaction lets the next boot resume an interrupted cleanup when the backup, remaining files, registry and quota still agree. Unrecognized staged homes and conflicting UID claims stop recovery.

## Install from MGU Store

The Store package contains JavaScript, systemd units and the OAP controller ordering drop-in. No native compilation is required. Build it with the MGU Store repository's packaging command from a checkout of that repository.

```sh
node deploy/hu artifact /path/to/Orphan-UID-Cleaner --out /path/to/output
```

In MGU Store, open **Sources → Add source** and enter `statist1c/Orphan-UID-Cleaner`. Refresh the source to get **Orphan UID Cleaner 0.4.21** and the optional **System Monitor MainApp Capture 0.1.4**. After installing or updating the Cleaner, use the Store’s restart prompt while parked. For USB installation, place the packages and matching catalog in the same folder. The background service audits during normal operation. Cleanup runs on a controller startup ordered after the cleanup service, such as a full MGU reboot. A sleep/wake that leaves the controller running only provides audit results.

Cleaner 0.4.21 adds the [optional startup summary](#between-boot-diagnostics-and-reporting). Incident reports can identify quota-only slots and list up to eight app IDs currently registered to a former UID. The reporter also checks the BMW build label when available. This update changes diagnostics only. The new reporting path has been tested offline and awaits cold-start validation in a vehicle.

Cleaner 0.4.19 and Maintenance Tool 0.4.6 verify newly queued homes across reboot using the mount, inode, timestamps, owner, mode and package fingerprint. A changed filesystem device number alone is accepted only across boots when that evidence still matches. Requests created with older Maintenance Tool versions retain their original checks.

Cleaner 0.4.20 can send a separate incident report after the normal initial and follow-up reports. It links a sampled registry disappearance to a later return, including across boots, and records the former UID's home and quota presence. It includes a bounded, redacted timeline when matching deployment or MainApp evidence is available. Unexpected-owner reports can include numeric ownership and file type. Raw logs, paths and process details stay local. Update the receiver before installing a client that sends incident reports.

A batch is queued at five copies and can continue on a later startup if it reaches its time budget. For each app, the cleaner retains only the backup of the newest successfully freed orphan by home modification time. It checks that backup's SHA-256 before deleting earlier completed backups. Incomplete archives and all backups created outside this tool stay untouched. Tool backups live under `/var/opt/orphan-uid-cleaner/recovery`.

## When the MGU has zero free app UIDs

Orphan UID Cleaner is packaged as a native MGU Store **Tool**. It installs service files without requesting a BMW app UID, so it should still install when the app UID pool is exhausted. An iDrive 7 owner confirmed that the Cleaner installed through MGU Store with zero free app UIDs. [MGU Store issue #387](https://github.com/robertnisipeanu/mgu-store/issues/387)

Install the tool from its Store source and restart the MGU while parked. On controller startup, the cleaner can recover app-install capacity when it finds groups of at least five orphaned homes for the same BMW app and the older homes pass its backup and ownership checks. It keeps the newest orphan in each group.

## Logs and recovery records

The automatic worker saves timestamps, boot IDs, reclaimed UIDs, skip reasons, and recovery errors in these files on the MGU:

- Current log: `/var/opt/orphan-uid-cleaner/recovery/cleanup.jsonl`
- Previous log, if rotated: `/var/opt/orphan-uid-cleaner/recovery/cleanup.jsonl.previous`

The worker rotates at 256 KiB and keeps one rotated copy. At startup it removes log files that have gone unmodified for 30 days. Backups and transaction records are outside this retention policy.

### Collect logs for a test report

From a computer with authorized SSH access to your MGU, replace `MGU_HOST` with its address. Run the second copy command if the previous log exists.

```sh
scp root@MGU_HOST:/var/opt/orphan-uid-cleaner/recovery/cleanup.jsonl .
scp root@MGU_HOST:/var/opt/orphan-uid-cleaner/recovery/cleanup.jsonl.previous .
ssh root@MGU_HOST 'journalctl -b --no-pager -u orphan-uid-cleaner.service -u orphan-uid-cleaner-boot.service' > orphan-uid-cleaner-journal.txt
```

Share the relevant log lines, tool and firmware versions, and free and held UID counts before and after the reboot. Redact vehicle identifiers and private paths before posting. Keep recovery archives and app data local. [Report results on issue #387](https://github.com/robertnisipeanu/mgu-store/issues/387)


- `orphan-uid-cleaner.service` logs changes to the audit results, including the newest orphan selected for retention and the older UIDs proposed for review.
- `orphan-uid-cleaner-boot.service` logs the UIDs successfully reclaimed in a completed run, reasons individual UIDs were skipped, and errors that stop a run.
- A backup's `manifest.json` records the app name, UID, original quota, file inventory and archive SHA-256. A `released` marker records successful release. These files live under `/var/opt/orphan-uid-cleaner/recovery`.

After a failed run, retain the matching backup manifest for local investigation. Capture the affected boot’s journal before restarting again if possible. If cleanup stopped after staging a home, preserve the staged home and archive. The next boot worker revalidates the recorded transaction and automatically resumes when its checks pass. It stops if it finds an unexpected file or live UID claim. Journal retention across MGU reboots still needs on-car verification. The backup manifests provide an on-disk record.

## Verification

| Check | Result |
| --- | --- |
| Manual cleanup on the owner's MGU | 105 confirmed orphaned UIDs released after verified backups. Free UIDs rose from 54 to 159, held UIDs fell from 148 to 43, and all 46 registered assignments matched the starting snapshot. |
| Cross-home ownership | Ten trigger-service files were located and verified in the other orphan homes' backups before their owning UIDs were released. The pilot defers candidates with ownership outside the public home. |
| Offline policy tests | `node test.js` covers the five-home threshold, newest retention, oldest-first order, continuing a selected batch below the trigger threshold and candidate exclusions. |
| Store packaging | Packed with the MGU Store tool builder and inspected the package manifest and payload. |
| Packaged worker in Docker | Tested the packaged 0.2.0 and 0.3.1 builds with real Linux files, file ownership, renames and libarchive archives. Controller state and quota responses were simulated. |

### Docker integration results

| Scenario | Observed result |
| --- | --- |
| Five orphan homes for one app | Freed the four oldest in order. The registered home and newest orphan stayed in place. Only the newest completed backup was retained. |
| Quota reports ownership outside the candidate home | Skipped that UID and processed the other eligible homes. |
| OAP controller already active | Skipped cleanup. |
| Archive read-back hash differs | Kept the original home and issued no quota writes. |
| Injected quota failure after staging | Preserved the recovery archive and automatically resumed on the next run when the UID and files still matched. |

### Automatic recovery in 0.3.1

Before backup, the worker checks for sufficient disk space for the archive plus a 64 MiB reserve. On the next full boot, it resumes interrupted cleanup when the backup, remaining files, registry and quota agree.

All nine packaged Docker scenarios passed, including automatic resume after staging or partial removal, refusal after UID reassignment, low-space refusal, and log rotation and expiration. The tests used real files and libarchive with simulated controller and quota responses.

### BMW library symlinks in 0.3.2

The cleaner archives symbolic links as links and verifies their recorded targets in the archive. It removes only the link inside a reclaimed home. The packaged Docker suite passed with a representative BMW library symlink in every fixture home. The skip log identifies the specific check and relative path for tree validation failures. Version 0.3.2 deferred any UID with ownership outside the public home.

### Batch progress and profile homes in 0.3.4

The worker saves its place after each candidate. When the 45-second admission budget is reached, it records a deferred event and the number of unprocessed candidates, then continues on a later controller startup. Each candidate gets fresh checks before any change.

The archive and recovery transaction now include matching personal profile homes. The worker reconciles quota inode ownership across the archived homes before staging. Files owned by another app UID and unexplained ownership outside those homes remain protected. The packaged Docker suite passed 12 scenarios, including profile cleanup, interruption with profile homes, and resuming a budget-limited batch.

### Cross-home trigger files in 0.3.5

The cleaner can archive the two known trigger state filenames found inside other obsolete public homes during manual cleanup. It verifies the owning UID belongs to an unregistered native trigger home with a registered counterpart and a quota hold. It releases the host UID first. Candidates with outside ownership stay queued for rechecking on a later boot. The worker preserves an unrelated or registered owner and never changes the foreign UID's quota during host cleanup.

Fourteen packaged Docker scenarios passed, including the supported cross-home files and refusal when their owner is registered.

### Larger BMW homes in 0.3.6

The five smartinterior homes recovered manually were about 71 MB each and contained filenames with spaces. The worker now handles those paths and allows up to 96 MiB of file contents per candidate. It verifies files and symlink targets in one private archive extraction, then removes the verification copy. The disk space check allows room for both copies and a 64 MiB reserve. All 15 packaged Docker scenarios passed, including a 70 MiB fixture with filenames containing spaces.

### Prioritized backlog and quota diagnostics in 0.3.7

On each boot the worker considers untried candidates before retrying previously deferred candidates. Quota skips distinguish a missing row from a mismatch and report the charged inode count, the count found in the candidate homes, and the number of homes examined. All 16 packaged Docker scenarios passed, including backlog priority and quota mismatch reporting.

### UID reports and timing in 0.3.8

The worker writes `/var/opt/orphan-uid-cleaner/recovery/uid-report.json` after a run. It contains the boot ID, free/held/registered totals before and after, and each app's remaining and released UID lists with counts. Held slots without a readable app name appear in a group with `app: null`. The two most recent reports are kept using `uid-report.json` and `uid-report.json.previous`. The counts come from the public homes, registry, UID reservations and quota listing. The cleanup backlog counts pending work and can be smaller than the held total.

The persistent `cleanup.jsonl` also records per-candidate timing in milliseconds, including completed ownership, backup, recheck and release phases. A shortfall in accounted-for quota inodes can be investigated over an authorized MGU shell with the bounded, read-only inspector. For example, for held UID 12203:

```sh
node /var/opt/orphan-uid-cleaner/current/cleaner.js --inspect-uid 12203
```

The inspector lists UID-owned paths under the public app tree and personal storage without following symlinks or crossing filesystem boundaries inside either tree. It marks results truncated when it reaches its scan budget. Redact profile identifiers and share only relevant entries.

All 17 packaged Docker scenarios passed, including grouped UID reports, report rotation, stage timings and read-only ownership inspection.

### Unexpected owner diagnostics in 0.3.9

When an attempted candidate contains a file owned by an unexpected UID, the cleaner records an `ownership-diagnostic` entry in `cleanup.jsonl`. It includes the owner UID and GID, relative path, file type and link count, local account and app registry matches, and process ownership and open or mapped references visible during the bounded scan. An empty reference list is only an observation made at cleanup time. The candidate stays protected while the owner is unexplained.

### Per-UID status and live owner inspection in 0.3.10

Each remaining UID in `uid-report.json` has a status. It can be queued, deferred, skipped in this run, kept as the newest duplicate, below threshold, or outside the current queue. Skip reasons are included when the worker observed them in this run.

To recheck unexpected owners of a specific held UID while the MGU is running, use an authorized shell. For example:

```sh
node /var/opt/orphan-uid-cleaner/current/cleaner.js --inspect-owner 12415
```

This bounded command reads the public and matching profile homes and reports unexpected owners and visible process references. It does not change homes, queues, or quotas. Redact personal information before sharing results.

Reference checks now scan processes once for all relevant paths in a candidate at each verification stage. Final pre-staging checks still run. All 19 packaged Docker scenarios passed. The performance impact still needs an on-car timing comparison.

### Backlog and run summaries in 0.4.0

The UID report shows ready and deferred queue counts per app. Ready means the candidate is queued for an attempt. Each attempt still has to pass the cleanup checks. The report includes the registered counterpart's UID and version, and the package version for each held home when readable. It carries forward a skip reason when the home still matches the previous report by app name, UID, version and modification time.

The `run` summary in `uid-report.json` and the summary in the final log event show elapsed time, stop reason, attempts, releases and average phase times for successfully timed releases. All 19 packaged Docker scenarios passed, including reason retention, version reporting, and run averages.

### Trigger companion recovery in 0.4.1

During the owner's 46-UID manual cleanup, five trigger UIDs required a second pass. Their quota also covered known trigger state files in retired Battery Guard and Service Call homes. The worker now looks for those two filenames when a trigger candidate has unaccounted-for inodes. It verifies that the host home is unregistered, checks live references, archives the individual files with the candidate's homes, and requires the complete quota inode count to match before staging. The rest of the host home stays in place. The same checks apply during interrupted-run recovery.

All 22 packaged Docker scenarios passed, including companion recovery, interrupted cleanup and refusal when the host home is registered. Automatic companion handling still needs an on-car test.

### Larger backups and size reporting in 0.4.2

The file-content limit is now 192 MiB per UID across all its archived paths. The 2,000-entry limit still bounds the scan. The worker logs source bytes and entry counts, or the measured lower bound when a limit stops the scan. It calculates space for the archive and verification copy using the candidate's actual size, with a 64 MiB free-space reserve. It verifies large files and archives with streamed SHA-256. A verified backup is required for every release.

All 23 packaged Docker scenarios passed, including a 110 MiB home, a home over the limit, and insufficient disk space.

### Ownership diagnostics retry in 0.4.3

The diagnostic reports whether quota lookup found an owner row on the file's filesystem and names any checks that could not finish. The running service repeats up to three pending ownership checks per start, after 60 seconds, and writes `ownership-diagnostic-retry` entries to its systemd journal. The retry checks at most one unexpected owner per candidate and reports when the walk was truncated. Only the early boot worker can release a UID, after rerunning all cleanup and backup checks.

```sh
journalctl -u orphan-uid-cleaner.service -b --no-pager
```

All 18 packaged Docker scenarios passed, including a UID 12000 file under `share/countlyFiles/`. The fixture confirmed that the worker logged its findings, preserved the affected home and continued with other eligible homes.

### Ownership retry summaries in 0.4.4

The running service writes an `ownership-diagnostic-retry-summary` entry each time the scheduled ownership check runs. It reports `completed` with the number checked, `no-eligible-cases` when no pending case is still held, or `failed` with an error code if available. The per-case diagnostic entries remain available in the same journal.

### Journal output fix in 0.4.5

Ownership retry messages now go to stderr so they reach the journal on MGUs configured to discard stdout. Thanks to Bosch-pixel for identifying the output setting on his MGU. [On-car report](https://github.com/robertnisipeanu/mgu-store/issues/387#issuecomment-7547509334)

### Boot and cleanup attribution in 0.4.6

Every cleanup event includes its kernel boot ID, cleaner run ID, and source. Startup records also show system uptime and the systemd invocation ID when available. `queue-loaded` distinguishes carried-over batches from the current scan, and `attempting` records the queue source for each UID. If a staged transaction resumes, `transaction-resume` shows the original boot and run when the transaction was created by 0.4.6 or later. The backup start and successful verification are recorded separately. A release is confirmed by `released` or `resumed-and-released`.

Live ownership diagnostics compare the reported basename with directory entries, so a name such as `[object Promise]` can be confirmed as literal. The live process scan allows up to 2.5 seconds and 10,000 file descriptors per diagnostic, and reports the limits and the number checked. Boot cleanup diagnostics retain their 1-second and 3,000-descriptor limits.

The read-only retry and `--inspect-owner` also report a recursive metadata inventory of `share/downloads` for up to four inspected homes. Each listing shows relative paths, types, ownership, sizes, and modification times, with a 128-entry limit per home and a shared time budget. Symlinks are listed without following them. File contents are never logged. Review relative filenames for sensitive information before sharing reports.

For an unexpected restart, preserve both `cleanup.jsonl` and `cleanup.jsonl.previous` under the recovery directory, along with the relevant MGU Store deploy logs. Use the boot ID to match the cleaner records to the system journal. A new boot ID confirms a kernel boot. The cleaner records its own actions, and the platform journal may have more evidence about what caused the restart.

```sh
journalctl --list-boots
journalctl -b <boot-id> -u orphan-uid-cleaner-boot.service --no-pager
journalctl -b <previous-boot-id> -n 150 --no-pager
```

### What to collect when a home is skipped

For a size-related skip, share the candidate UID and the complete redacted `skipped` line from `cleanup.jsonl`. A line that says “at least” reports the amount measured before the limit stopped the scan. The limit applies to file contents before compression. An insufficient-space line reports the measured source size, required space, and available space. Please also include the run summary from `uid-report.json`.

For an unexpected UID 12000 owner, share the redacted `ownership-diagnostic` entry or use the read-only `--inspect-owner <UID>` command while the MGU is running. An incomplete scan leaves ownership and reference questions open. For paths such as `share/downloads/[object Promise]`, a redacted directory listing can confirm the exact filename.

### Live verification

| Check | Status |
| --- | --- |
| Automatic boot recovery | Verified on iDrive 7. In one recorded run, the Cleaner freed eight slots and all 47 registered apps retained their UIDs. |
| Diagnostic uploads | Verified on two iDrive 7 head units. |

Manual results and reports from another affected iDrive 7 owner are in [MGU Store issue #387](https://github.com/robertnisipeanu/mgu-store/issues/387). Recovery frees existing UID slots. Investigation of why BMW's installer leaves orphaned homes is ongoing.
