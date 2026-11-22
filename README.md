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

**Nothing is ever written to the dying disk.** No deletes, no renames, no changed dates, no temp
files, no write access asked for on anything it reads.

It is written in Rust with a native Slint interface, with no browser engine inside.

## What it does not do

It doesn't image disks, undelete files, repair a damaged file system, read non-Windows file
systems (ext4, HFS+, APFS), copy encrypted (EFS) files, copy from network shares or read SMART
values (VibeCheckup does that).

## What it touches on your PC

- **Admin rights:** only to read another user's profile (the usual case for a disk taken out of
  another PC): one Windows prompt, and a short helper that only opens the files and folders. The
  app does all the reading itself, the helper never reads a file's contents and never writes, and
  the app itself never runs as admin.
- **Keeps:** settings in `%APPDATA%\com.tedkj.viberescue` and each rescue's progress in
  `%LOCALAPPDATA%\com.tedkj.viberescue`. Run from a USB stick (or with a file named `portable`
  next to the exe) it keeps them in `VibeRescue-data` beside the exe instead, so it fits a field
  kit. A rescue's records (the owner's name if you typed one, both disks, where it went, and for a
  rescue that never finished its file list and log) stay there until you delete them.

## What it connects to

Nothing, except getvibeware.com when you press About's "Check this install" (and the network
share, if you pick one as the destination). No accounts, no tracking.

## Download

Get the installer from [Releases](https://github.com/tedkj/viberescue/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer and the app are code signed by "Open Source Developer Ted Kenneth Johansen" (the
certificate's name): right-click the file, Properties › Digital Signatures. Compare the
installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeRescue_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\viberescue.exe`. `vendor/` holds Slint's `i-slint-core` with
one small repaint fix; `vendor/README.md` says what changed and why.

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
