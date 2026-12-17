"""Create an auditable fixed-list package. Never include private pairing JSON, CA files or caches."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
root = Path(__file__).resolve().parents[1]
with ZipFile(root / "public/L4-Unify-Connector.zip", "w", compression=ZIP_DEFLATED) as archive:
    archive.writestr("images/README.txt", "Place approved BIGIP-<version>-<build>.iso here. Optional trusted <filename>.iso.sha256. See README-KO.txt.")
    for name in ["Start-Capture.cmd","requirements-capture.txt","capture.py","alteon_capture.py","Start-Backup.cmd", "alteon_dump.py", "requirements-backup.txt", "Start-UCS.cmd", "requirements-ucs.txt", "ucs.py", "Start-OS.cmd","software.py","README-KO.txt", "Check.cmd", "Start.cmd", "Start-Control.cmd", "l4_connect.py", "vendors.py", "metrics.py"]:
        archive.write(root / "connector" / name, name)
