# Orphan UID Cleaner

An optional MGU Store tool for BMW iDrive 7. It detects obsolete BMW app homes that still hold application UIDs and prepares recovery on the head unit. It uses JavaScript and the MGU's existing Node runtime.

## How it works

The service audits at startup and every 15 minutes. When five or more quota-held orphan homes match a currently registered BMW app, it selects the newest orphan to keep and lists the others oldest first. Age comes from the home directory's modification time. A higher UID breaks timestamp ties.

The experimental boot worker runs before the OAP controller, with a fresh inventory. It checks reservations, process and file references, mounts, registry identity and quota inode ownership. It archives the public home on the MGU, reads back every regular file and compares its hash, saves the archive checksum and original metadata, and rechecks the candidate. It stages the home by rename, clears quota limits while the staged files still hold the UID, and verifies quota release after removing the staged files. Homes with symlinks, unsupported metadata, unexplained quota ownership or profile files still charged to the UID are deferred. The worker has per-home size and entry limits, a per-start time budget and a backup count cap. A staged home left by an interrupted cleanup blocks further cleanup until reviewed.

## Install preview

The Store package contains JavaScript, systemd units and the OAP controller ordering drop-in. No native compilation is required. Build it with the MGU Store repository's packaging command from a checkout of that repository.

```sh
node deploy/hu artifact /path/to/Orphan-UID-Cleaner --out /path/to/output
```

The resulting tool archive can be served with a Store catalog from a local source such as USB. A GitHub Store source requires a release asset and a catalog release. The preview starts the audit service. The destructive boot pilot is gated by a separate local enable marker until startup ordering, quota behavior and recovery are verified on hardware. Once enabled on validated firmware, its scans, backups and cleanup run on the MGU without a PC. Pilot archives live under `/var/opt/orphan-uid-cleaner/recovery`.

## Verification

| Check | Result |
| --- | --- |
| Manual cleanup on the owner's MGU | 105 confirmed orphaned UIDs released after verified backups. Free UIDs rose from 54 to 159, held UIDs fell from 148 to 43, and all 46 registered assignments matched the starting snapshot. |
| Cross-home ownership | Ten trigger-service files were located and verified in the other orphan homes' backups before their owning UIDs were released. The pilot defers candidates with ownership outside the public home. |
| Offline policy tests | `node test.js` covers the five-home threshold, newest retention, oldest-first order, continuing a selected batch below the trigger threshold and candidate exclusions. |
| Store packaging | Packed with the MGU Store tool builder and inspected the package manifest and payload. |
| Automatic boot worker | Requires hardware validation of systemd ordering, tar and quota behavior, and interrupted cleanup recovery. |

Manual results and reports from another affected iDrive 7 owner are in [MGU Store issue #387](https://github.com/robertnisipeanu/mgu-store/issues/387). Recovery frees existing UID slots. Investigation of why BMW's installer leaves orphaned homes is ongoing.
