import os
import subprocess
import requests
import zipfile
import yara
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = "/var/lib/ravenwatch/rules"
REMOTE_RULES = os.path.join(RULES_DIR, "community_rules.yar")

REPO_PATH = "/".join(["YARAHQ", "yara-forge"])
API_URL = f"https://github.com{REPO_PATH}/releases/latest"
DIRECT_URL = f"https://github.com/{REPO_PATH}/releases/latest/download/yara-forge-rules-core.zip"

class SignatureUpdater:
    def __init__(self):
        os.makedirs(RULES_DIR, exist_ok=True)

    def _resolve_latest_zip_url(self):
        try:
            resp = requests.get(
                API_URL,
                headers={"User-Agent": "RavenWatch-Antivirus/1.0", "Accept": "application/vnd.github+json"},
                timeout=15
            )
            if resp.status_code == 200:
                for asset in resp.json().get("assets", []):
                    if asset.get("name") == "yara-forge-rules-core.zip":
                        return asset["browser_download_url"]
        except Exception:
            pass
        return DIRECT_URL

    def update_yara_rules(self, status_callback=None):
        """Downloads and validates fresh YARA rules safely."""
        zip_path = os.path.join(RULES_DIR, "latest_rules.zip")
        try:
            if status_callback:
                status_callback("Resolving latest YARA-Forge release...")

            download_url = self._resolve_latest_zip_url()

            if status_callback:
                status_callback("Downloading latest YARA threat rules...")

            with requests.get(
                download_url,
                headers={"User-Agent": "RavenWatch-Antivirus/1.0"},
                stream=True,
                timeout=60
            ) as resp:
                resp.raise_for_status()
                with open(zip_path, "wb") as out:
                    for chunk in resp.iter_content(chunk_size=65536):
                        out.write(chunk)

            if not zipfile.is_zipfile(zip_path):
                return False, "Downloaded file was not a valid ZIP archive."

            if status_callback:
                status_callback("Extracting and validating YARA signatures...")

            with zipfile.ZipFile(zip_path, "r") as zf:
                yar_files = [f for f in zf.namelist() if f.endswith(".yar")]
                if not yar_files:
                    return False, "No .yar file found in downloaded archive."

                extracted_data = zf.read(yar_files[0])
                temp_yar = os.path.join(RULES_DIR, "temp_validate.yar")
                with open(temp_yar, "wb") as f:
                    f.write(extracted_data)

            yara.compile(filepath=temp_yar)
            os.replace(temp_yar, REMOTE_RULES)

            return True, f"YARA updated ({datetime.now().strftime('%H:%M:%S')})"
        except Exception as e:
            return False, f"YARA update failed: {str(e)}"
        finally:
            if os.path.exists(zip_path):
                os.remove(zip_path)

    def update_clamav_db(self, status_callback=None):
        """Updates ClamAV definitions in root, Docker (sudo), or desktop (pkexec)."""
        try:
            if status_callback:
                status_callback("Updating ClamAV virus definitions...")

            if os.geteuid() == 0:
                subprocess.run(["systemctl", "stop", "clamav-freshclam"], capture_output=True, text=True)
                try:
                    result = subprocess.run(["freshclam"], capture_output=True, text=True)
                finally:
                    subprocess.run(["systemctl", "start", "clamav-freshclam"], capture_output=True, text=True)
            elif os.path.exists("/.dockerenv"):
                result = subprocess.run(["sudo", "-n", "freshclam"], capture_output=True, text=True)
            else:
                cmd = [
                    "pkexec", "bash", "-c",
                    "systemctl stop clamav-freshclam && freshclam && systemctl start clamav-freshclam"
                ]
                result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode == 0:
                return True, "ClamAV definitions updated."
            err = (result.stderr or result.stdout).strip()
            return False, f"ClamAV update error: {err}"
        except Exception as e:
            return False, f"ClamAV update failed: {str(e)}"
