#!/usr/bin/env python3
"""Pack the player handout into a reproducible zip.

Timestamps are fixed and Unix permissions are set explicitly, so the same
inputs give the same archive on Windows, Linux and macOS.
"""
import pathlib
import zipfile

HANDOUT = pathlib.Path(__file__).resolve().parent.parent / "challenge" / "handout"
ARCHIVE = HANDOUT / "neurostim_blackbox.zip"
ENTRIES = (("neurostim_cli", 0o100755), ("README.md", 0o100644))


def main() -> None:
    # Read everything first: a missing file must not leave a broken archive.
    contents = {name: (HANDOUT / name).read_bytes() for name, _ in ENTRIES}
    contents["README.md"] = contents["README.md"].replace(b"\r\n", b"\n")
    with zipfile.ZipFile(ARCHIVE, "w") as archive:
        for name, mode in ENTRIES:
            info = zipfile.ZipInfo(name)
            info.create_system = 3  # Unix, so the mode bits are honoured
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = mode << 16
            archive.writestr(info, contents[name])
    print(f"[+] Done: {ARCHIVE}")


if __name__ == "__main__":
    main()
