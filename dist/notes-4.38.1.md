# ServerScrub 4.38.1

[4.38.1] - 2026-12-03

### Fixed

- **The real-time monitor quarantined system files through cPanel's
  `/home/virtfs` jail mirrors.** Those folders are bind mounts of system
  directories, one per jailed user, so quarantining
  `/home/virtfs/<user>/usr/local/backuply/license.php` moved the real file and
  broke Backuply's and Softaculous's licences until their own jobs re-downloaded
  them, after which it happened again. The scheduled scanner already pruned
  `/home/virtfs`; the monitor now skips it in every directory walk and before a
  file is opened, and the scanner's skip list names it too.

### Known limitations in this release

- The fix was proved with plain directories standing in for `/home/virtfs`;
  the test container refused a real bind mount.
- It was checked against the monitor's watch walk, not live inotify events.
- Not yet tested against real cPanel jails, a live daemon, or 132-account
  scale.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
