# VibeRescue

Files off a dying disk on Windows, gently: documents and pictures first, every copy checked, and a
report of what was not saved.

Pick what to save (a folder, a user profile or a whole drive) and where to put it, on another
physical disk or a network share. VibeRescue copies the desktop, documents and pictures first,
then the rest, smallest files first. It reads with short timeouts and small reads near bad areas,
skips what stalls and comes back for it later, and reads every copy back from the destination to
check it against what it read from the source. Pause it, unplug things, even let the PC crash: the
rescue picks up where it was. It ends with a report, one HTML page you can print or hand to the
disk's owner, of what was not copied and why.

**Nothing is ever written to the dying disk.** No deletes, no renames, no dates set, no temp
files, no write access asked for on anything it reads. (Windows itself may update a file's
last-access time when it is read.)

It is written in Rust with a native Slint interface, with no browser engine inside.

## What it does not do

It doesn't image disks, undelete files, repair a damaged file system, read non-Windows file
systems (ext4, HFS+, APFS), copy encrypted (EFS) files, copy from network shares or read SMART
values (VibeCheckup does that).

A rescue of a whole drive does not copy the Windows, Program Files, Program Files (x86) and
Recovery folders or the recycle bin at the top of that drive. If you kept files of your own in one
of those folders, pick that folder as the source to rescue it.

## What it touches on your PC

- **Admin rights:** only to read another user's profile (the usual case for a disk taken out of
  another PC): one Windows prompt, and a short helper that only opens the files and folders. The
  app does all the reading itself, the helper never reads a file's contents and never writes, and
  the app itself never runs as admin. While such a rescue runs (up to 72 hours), the helper hands
  the app open handles to that profile's files, so a program running as you could reach those
  files through the app. The helper is this same program, VibeRescue.exe, started again with
  administrator rights. The Windows prompt shows its publisher. Check it before you agree. It
  also works when a standard user types an administrator's name and password (or PIN) at the
  Windows prompt.
- **Machine-wide record:** the command line, run from a shell started as administrator, keeps
  what it checked and started in `HKLM\SOFTWARE\VibeRescue\CommandLine` (administrators write,
  users read), so a file in your own folders cannot steer it. Uninstalling leaves that key; an
  administrator can remove it with `reg delete "HKLM\SOFTWARE\VibeRescue" /f`.
- **Keeps:** settings in `%APPDATA%\com.tedkj.viberescue` and each rescue's progress in
  `%LOCALAPPDATA%\com.tedkj.viberescue`. Run from a USB stick (or with a file named `portable`
  next to the exe) it keeps them in `VibeRescue-data` beside the exe instead, so it fits a field
  kit. A copy on the drive that holds Windows or your AppData folder is never taken for a stick:
  it is portable only with the `portable` file. A rescue's records (the owner's name if you typed one, both disks, where it went, and for a
  rescue that never finished its file list and log) stay there until you delete them. Each job
  record also keeps this PC's machine ID (Windows' MachineGuid), so a stick carried between PCs
  offers each PC only its own jobs.
- **Uninstalling** removes the two exes, the licence files, the Start menu shortcut and the
  uninstall entry. The settings and progress folders above stay, with any rescue records in them,
  and so does the machine-wide key. If the installed copy ran portable, its `VibeRescue-data`
  folder stays in the install folder, and the uninstaller says where.

## What it connects to

Nothing, except getvibeware.com when you press About's "Check this install" (and the network
share, if you pick one as the destination: its server's name is also looked up, to tell whether
the share is on this PC). No accounts, no tracking. The command line connects
to nothing but a destination on a mapped network drive you give it (or put its `--out` file on).

"Check this install" fetches the signed release list. The signature part of the check stays
offline, so it does not ask whether the signing certificate was revoked. It compares each file
with the signed release list instead. An old copy of that list can hide that a newer version
exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibeRescue-cli.exe`, installed beside `VibeRescue.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeRescue`), is VibeRescue for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibeRescue-cli.exe sources` in PowerShell waits for it and captures the answer.
`VibeRescue-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeRescue can use it from that alone. Every answer says whether the command line
ran `elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file,
on every outcome but a wrong command line; it is refused before any work when its name does not
end in `.json`, when its folder does not exist, when it would land in VibeRescue's own data folders
(or, elevated, in Windows, Program Files or a Startup folder), or when a file is already there
(unless `--overwrite`). A refusal carries a word in `error.state` (`exists`, `own_folder`,
`network_drive`, `link_on_path`, ...), never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `sources [--private] [--limit N]` | The local disks VibeRescue can rescue from and the user profiles on them, as the window's first screen lists them |
| `check <source> --to <folder> [--disks-differ] [--max 110s] [--private]` | A planned rescue judged without copying anything: can this shell read the source, how much is there (counted as the rescue's own walk counts it), does it fit, may the destination take it (`verdict`, `why_not` codes such as `same_disk`, `inside_source`, `unproven`, and `warnings` such as `system_volume`, `cloud_synced`, `network_share`). With verdict ok it saves the pre-flight under a `check_id` (for a day) |
| `run <check id> [--skip-denied] [--report f.html [--customer name]] [--max 110s] [--private]` | Starts exactly the rescue that check judged, with the window's own copy, into a new job folder on the destination; everything is judged again first |
| `resume <job> [same options] [--disks-differ]` | Carries on an unfinished job: one the command line started, or one the window started that nobody holds (one started with administrator rights from an elevated shell) |
| `end <job> [--disks-differ]` | The window's Stop for a job that waits: the job ends, the parts of the files it had not finished go, what was copied stays |
| `forget <job>` | The window's Forget it: the job is saved as stopped and its file list and log go; nothing on any disk is touched |
| `delete-job <job>` | The window's Delete: a job's file and records go from VibeRescue's data folder (one that still says unfinished too, once nothing holds it) |
| `jobs [--private] [--limit N]` | The rescue jobs saved on this PC and their state: unfinished, stopped, finished (`command_line` says whether `resume`, `end` and `forget` take one) |
| `history [--limit N]` | The checks the command line saved, and how their jobs stand |
| `start run\|resume ...`, `status <run>`, `stop <run>`, `runs` | A rescue in the background (one at a time); `stop` is the window's close: the job stays resumable |

The command line can do what the window does, the window's way.

### The short version

- It runs VibeRescue's own rescue engine, as the window does, and never asks for administrator
  rights itself.
- `run` starts only a rescue that `check` judged, and judges everything again first.
- Nothing on the source is written (Windows may update a file's last-access time), and no output
  of any command may land on the source's disk.
- The copy may go to the Windows volume, a cloud-synced folder or a mapped network share, each
  with a warning, but never to a disk Windows proves is the source's.
- `check` walks the whole source once, which is real wear on a weak disk: check a source once, and
  bound it with `--max`.
- No answer names a file inside the source, and disk and volume serial numbers appear only with
  `--private`.
- Some cases have not been run by hand yet (listed below, under "Not yet run by hand").

### Administrator rights

The rescue runs with VibeRescue's own engine, exactly as the window runs it, and the command line
**never raises itself to administrator**: no UAC prompt, no helper. In a shell you already started
as administrator it turns on that shell's backup privilege, the same step the window's helper takes
after its one prompt, and then reads another user's profile like any other source
(`backup_privilege` says so); that is the window's own risk, without a prompt of its own: an agent
in an elevated shell reads any profile on any disk. Not elevated, another user's profile answers
`needs_admin` (exit 0) and saves no pre-flight, and what this account cannot read inside a source
is counted (`needs_admin`) and listed in the window's report.

A job started from an elevated shell is saved as needing administrator rights, as the window saves
one: the window asks for them at a resume, and the command line resumes it from an elevated shell.
Because any program of your account can write VibeRescue's data folder, an elevated shell never
takes a saved check or job file on its word alone: a check it made is bound in an
administrators-only record (`HKLM\SOFTWARE\VibeRescue\CommandLine`, Administrators write, Users
read) and used up by its run (`check_unbound` otherwise), and it resumes or ends only a job an
elevated run of the command line recorded there, its source and job folder proved again
(`no_record`, `changed`).

### From check to run

It only ever reads the source (no pre-read, no second pass of its own, no read-back of the source:
each copy is checked by reading the destination back). `run` takes only a check id: the source and
the destination are walked again and compared with the check by identity (`changed` otherwise),
and every refusal of `check` is judged again (the same disk, inside the source, VibeRescue's own
folders, a source on a network drive, disks Windows cannot tell apart), with the free space
measured again.

### Where the copy may go

As in the window, the destination may be on the Windows volume, in a cloud-synced folder (its sync
client then uploads the customer's files and sign-ins) or on a network share, through the drive
letter mapped to it (`--to Y:\Rescue`; a `\\server\share` typed as text stays refused, map a letter
to it): each is said as a warning. A share's folder is walked by its names and never through a
link, and the pre-flight binds the share the letter led to (`changed` when it leads elsewhere at
the run); a share this PC serves itself (its volume serial is one of this PC's, or Windows names
its server as this PC) is judged as the local volume it serves, so the source's own disk through a
share is still the same disk, and a share whose place cannot be told is refused (`dest_unknown`).
A destination on a mapped share is refused when it is one of VibeRescue's own folders reached
through the share, also by its short name or another spelling (`own_folder`).

Disks Windows cannot tell apart (USB bridges, virtual disks, Storage Spaces) take
`check --disks-differ`, your statement that they differ, kept with that check and its job as the
window keeps a Start anyway; a resume asks again only where the window asks (`unproven`,
`other_serial`), answered by `resume --disks-differ`. A disk Windows proves is the source's is
always refused.

### How it copies

The job folder is made inside the destination by its handle and held for the whole run (it, and
every folder above it, cannot be renamed or swapped meanwhile); every file is written under its
part name and renamed into place, never over another file, and nothing is ever made through a
link. The job's record is the window's (`rescue-<id>.json`, `.files`, `.log`), so the window shows
and resumes a command-line job and the reverse; its file list and log go when the job ends. One
rescue runs at a time, and a check and a rescue of the same disk never run together. `--report`
writes the window's customer report at the end, never over a file; the names of the files not
copied go in only with `--private`.

Source files are opened for reading only, by handle from the source's root held open, one name at
a time and never through a link, each proved to be the file the walk listed before a byte is read:
on NTFS by its file id (its size and time are then the open file's own, which a dirty shutdown can
leave newer than the folder's listing), on any other file system (FAT32, exFAT, ReFS and the rest)
by the size and last write the walk listed. A folder swapped for a link meanwhile, or another file
in its place, is not copied (listed with its code). Windows may update a source file's last-access
time; nothing else on the source is written, and no output (`--out`, `--report`, a background
run's file) of any command may land anywhere on the disk of the source or of any unfinished job's
source (`inside_source`, `same_disk`).

The job's record files and its job file are written by handle, never through a link (a final
record that cannot be written answers `failed`, `records`, never finished); a finished job leaves
none behind. A resumed job skips a file it placed only when the destination still holds that very
file (its identity, size and time); a command-line job whose record of placed files is missing is
refused (`records`); files the window placed are trusted on their size, as the window trusts them,
and the summary says how many.

**Finish interrupted rescues in this version before starting an older VibeRescue window.**
If a file changed size between the folder listing and the copy, this version records how many
bytes it saved. An older window can treat that record as damaged and delete the information
needed to resume as soon as it opens. The files already copied stay in place. This version
can resume older jobs using the size from the original listing.

### Running in the background

A background run (`start run` or `start resume`) leaves the terminal's job when the job allows it,
so it keeps running after the terminal closes. `stop <run>` ends it, and the job stays resumable.
With `--out <file> --overwrite`, the old file is gone once the run starts.

### Ending, forgetting and deleting a job

`end`, `forget` and `delete-job` are the window's Stop, Forget it and Delete. `end` proves the job
again as a resume does and stops it at once, so the engine itself deletes the unfinished parts its
record names (never another job's) and saves the job stopped; `forget` saves it stopped and deletes
its file list and log without touching any disk; `delete-job` deletes a job's file and any records
left, under the job's lock (a window or a run holding it answers `busy`; a record file it cannot
delete is said, `records_left`).

### What it contacts

It contacts no other machine but a destination share you gave it (and one a window job was started
on): a source on a network drive or share is refused before anything opens it.

### What check reads

The source may be a failing disk, so `check` reads it patiently, but it does walk the whole source,
as the rescue's first walk does: each folder in it reached from the source's root one name at a
time and listed once. On a weak disk that is real wear and time (a whole volume's folders, or the
hundreds of thousands of a busy profile), so check a source once, not in a loop, and bound it with
`--max`. One check per disk at a time (a second one is `busy`), folders only (no file is opened,
cloud placeholders are never opened or listed), each with the window's own time limit, and the
whole check stops at `--max` with what it found (`partial`, exit 1); a read Windows itself hangs on
cannot be ended, so the answer is printed but the process may not exit until Windows lets go.

Links are never followed, with one exception: a profile's own Desktop, Documents, Downloads,
Pictures, Music, Videos, Favorites, Contacts, Links, Saved Games, Searches or 3D Objects that is a
link to another folder of the same physical disk, unless that folder is a volume's root, the source
itself, inside it or holding it (a link the window's rescue would follow and this does not is
counted in `profile_links_not_followed`). The source's and the destination's paths are walked from
the drive's root and opened only by the names found there (a name two folders answer to without
case is refused, `ambiguous_name`). To hold its lock a check makes VibeRescue's own data folder
when the window never ran on that PC, and only that folder.

### What it says and what it leaves

Profile names are given (they are how a source is chosen); the name of a file inside a source never
is, only counts and sizes. Disk and volume serial numbers only with `--private` (`withheld` says
what was left out). The window's saved jobs are read read-only: a job's lock is never opened
(`in_use` says `unknown` while its lock file is there), and a damaged job file is reported, never
repaired. The command line's own leftover record files (an ended job's, or a killed run's before
its job file was written, whose lock nobody holds) are deleted by the next command.

### Not yet run by hand

These cases have not been run by hand yet:

- a run from a FAT32 stick, and one from an exFAT stick
- a disk after a dirty shutdown
- a run on ReFS
- another user's profile from an elevated shell
- a rescue onto a mapped NAS share, and its resume

### A real run

Paths shortened:

```text
> VibeRescue-cli.exe check C:\...\disk\src --to C:\...\disk\dest
{
  "app": "viberescue",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "check",
  "ok": true,
  "result": {
    "summary": "C:\\...\\disk\\src is a folder this account can read. It holds 6 files, 4.5 KB; 3.8 KB of it is copied (files on this disk). C:\\...\\disk\\dest has 221 GB free: it fits. The destination is refused (1 reason: see why_not).",
    "check_id": null,
    "expires": null,
    "not_saved": null,
    "backup_privilege": false,
    "start_by": null,
    "verdict": "refused",
    "why_not": [
      "same_disk"
    ],
    "warnings": [
      "system_volume"
    ],
    "source": {
      "path": "C:\\...\\disk\\src",
      "kind": "folder",
      "readable": true,
      "needs_admin": false,
      ...
    },
    "size": {
      "state": "counted",
      "complete": true,
      "files": 6,
      "bytes": 4450,
      "copy_bytes": 3750,
      "online_only": 1,
      "links": 1,
      ...
    },
    "destination": {
      "path": "C:\\...\\disk\\dest",
      "free_bytes": 220595093504,
      "fits": true,
      ...
    },
    "elapsed_ms": 137,
    "max_ms": 110000,
    "withheld": [
      "source.disk_serial",
      "destination.disk_serial"
    ]
  }
}
```

## Download

Get the installer from [Releases](https://github.com/tedkj/viberescue/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeRescue.exe, VibeRescue-cli.exe and the uninstaller are code signed by "Open
Source Developer Ted Kenneth Johansen" (the certificate's name): right-click the file, Properties ›
Digital Signatures. Compare the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeRescue_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeRescue_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeRescue.exe`; it keeps what it saves in `VibeRescue-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\viberescue.exe`, its command line at
`target\release\viberescue-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities and a handful of
"unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeRescue_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
