"""Zips the generated DEX files into the fixture APK with fixed timestamps (usage: WORK_DIR OUT_APK)."""
import sys
import zipfile

work, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
    for name in ("classes.dex", "classes2.dex"):
        info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(f"{work}/{name}", "rb") as handle:
            archive.writestr(info, handle.read())
