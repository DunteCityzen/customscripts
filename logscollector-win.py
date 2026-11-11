#!/usr/bin/env python3
"""
logscollector.py - Forensic artifact / log collection tool for offline Windows disk images.

Designed to run against a READ-ONLY mounted Windows volume (e.g. a VHD/E01/dd image
mounted via libewf, xmount, qemu-nbd, etc. on a Linux forensic workstation) and copy
out a broad set of forensic artifacts, hashing everything it collects and producing
a manifest suitable for chain-of-custody purposes.

Author note: This does NOT alter the source image. It only reads from it.
"""

import argparse
import csv
import hashlib
import json
import logging
import os
import shutil
import sys
import time
from datetime import datetime, timezone

BANNER = r"""
       █▓▒░ logscollector ░▒▓█ 
    ▄████▄   ▄████▄   ▄████▄   ▄████▄   ▄████▄ 
   ███▀▀███  ███▀▀███ ███▀▀███ ███▀▀███ ███▀▀███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ███   ███ ███   ███ ███   ███ ███   ███ ███   ███
   ▀█████▀   ▀█████▀   ▀█████▀   ▀█████▀   ▀█████▀ 
             by Mr. Robot.txt
"""

print(BANNER)

TOOL_VERSION = "2.0.0"
HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB


# --------------------------------------------------------------------------- #
# Logging setup
# --------------------------------------------------------------------------- #
def setup_logging(output_dir, verbose=False):
    log_path = os.path.join(output_dir, "collection.log")
    level = logging.DEBUG if verbose else logging.INFO

    logger = logging.getLogger("logscollector")
    logger.setLevel(level)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")

    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    return logger


# --------------------------------------------------------------------------- #
# Mount point validation
# --------------------------------------------------------------------------- #
def is_path_mounted(path):
    """Check whether `path` (or an ancestor) appears as a mountpoint in /proc/mounts."""
    path = os.path.realpath(path)
    try:
        with open("/proc/mounts", "r") as f:
            mountpoints = {line.split()[1] for line in f}
    except OSError:
        return None  # Can't determine (e.g. non-Linux); caller should warn, not fail hard

    while True:
        if path in mountpoints:
            return True
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def get_mount_options(path):
    """Return the mount options string for the filesystem backing `path`, or None."""
    path = os.path.realpath(path)
    best_match = None
    best_opts = None
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 4:
                    continue
                mnt_point, opts = parts[1], parts[3]
                if path == mnt_point or path.startswith(mnt_point.rstrip("/") + "/"):
                    if best_match is None or len(mnt_point) > len(best_match):
                        best_match = mnt_point
                        best_opts = opts
    except OSError:
        return None
    return best_opts


def validate_source(path, require_ro, allow_missing_mount_check, logger):
    if not os.path.exists(path):
        logger.error(f"Source path does not exist: {path}")
        return False
    if not os.path.isdir(path):
        logger.error(f"Source path is not a directory: {path}")
        return False

    mounted = is_path_mounted(path)
    if mounted is None:
        logger.warning("Could not read /proc/mounts to verify mount status (non-Linux host?).")
    elif mounted is False:
        msg = f"Source path {path} does not appear to be a mount point."
        if allow_missing_mount_check:
            logger.warning(msg + " Continuing because --allow-unmounted was specified.")
        else:
            logger.error(msg + " Refusing to continue (use --allow-unmounted to override).")
            return False
    else:
        logger.info(f"Confirmed {path} is a mount point.")

    opts = get_mount_options(path)
    if opts is not None:
        opts_list = opts.split(",")
        logger.info(f"Mount options for {path}: {opts}")
        if "ro" in opts_list:
            logger.info("Mount is read-only (ro). Good - forensically sound.")
        elif "rw" in opts_list:
            msg = f"Mount for {path} is READ-WRITE (rw), not read-only."
            if require_ro:
                logger.error(msg + " Refusing to continue (use --allow-rw to override, NOT recommended).")
                return False
            else:
                logger.warning(msg + " Continuing because --allow-rw was specified. "
                                      "This risks altering the source evidence!")
        else:
            logger.warning(f"Could not determine ro/rw state from mount options: {opts}")
    else:
        logger.warning("Could not determine mount options for source path.")

    return True


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(HASH_CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        return f"ERROR: {e}"


# --------------------------------------------------------------------------- #
# Manifest
# --------------------------------------------------------------------------- #
class Manifest:
    def __init__(self):
        self.entries = []  # list of dicts

    def add(self, category, src, dst, size, sha256, status, error=""):
        self.entries.append({
            "category": category,
            "source_path": src,
            "collected_path": dst,
            "size_bytes": size,
            "sha256": sha256,
            "status": status,
            "error": error,
            "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        })

    def write(self, output_dir):
        json_path = os.path.join(output_dir, "manifest.json")
        csv_path = os.path.join(output_dir, "manifest.csv")

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(self.entries, f, indent=2)

        if self.entries:
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=list(self.entries[0].keys()))
                writer.writeheader()
                writer.writerows(self.entries)

        return json_path, csv_path


# --------------------------------------------------------------------------- #
# Collector
# --------------------------------------------------------------------------- #
class ArtifactCollector:
    def __init__(self, source_root, output_dir, logger, manifest,
                 dry_run=False, no_hash=False, skip_categories=None, only_categories=None):
        self.source_root = source_root
        self.output_dir = output_dir
        self.logger = logger
        self.manifest = manifest
        self.dry_run = dry_run
        self.no_hash = no_hash
        self.skip_categories = {c.lower() for c in (skip_categories or [])}
        self.only_categories = {c.lower() for c in (only_categories or [])}
        self.stats = {"copied": 0, "skipped": 0, "missing": 0, "errors": 0}

    def _category_enabled(self, category):
        cat = category.lower()
        if self.only_categories:
            return cat in self.only_categories
        return cat not in self.skip_categories

    def src(self, *parts):
        return os.path.join(self.source_root, *parts)

    def dst(self, *parts):
        return os.path.join(self.output_dir, *parts)

    def collect(self, category, src_path, dst_path, recursive=True):
        """Copy a file or directory from the mounted image, hashing as it goes."""
        if not self._category_enabled(category):
            return

        if not os.path.exists(src_path):
            self.logger.debug(f"[{category}] Not present, skipping: {src_path}")
            self.stats["missing"] += 1
            return

        if self.dry_run:
            self.logger.info(f"[DRY-RUN][{category}] Would collect: {src_path} -> {dst_path}")
            return

        try:
            if recursive and os.path.isdir(src_path):
                self._collect_dir(category, src_path, dst_path)
            else:
                self._collect_file(category, src_path, dst_path)
        except Exception as e:
            self.logger.error(f"[{category}] Failed to collect {src_path}: {e}")
            self.manifest.add(category, src_path, dst_path, 0, "", "error", str(e))
            self.stats["errors"] += 1

    def _collect_file(self, category, src_path, dst_path):
        os.makedirs(os.path.dirname(dst_path), exist_ok=True)
        shutil.copy2(src_path, dst_path)
        size = os.path.getsize(dst_path)
        digest = "" if self.no_hash else sha256_file(dst_path)
        self.logger.info(f"[+] [{category}] Copied: {src_path}" + (f"  sha256={digest}" if digest else ""))
        self.manifest.add(category, src_path, dst_path, size, digest, "copied")
        self.stats["copied"] += 1

    def _collect_dir(self, category, src_dir, dst_dir):
        os.makedirs(dst_dir, exist_ok=True)
        for root, dirs, files in os.walk(src_dir):
            rel = os.path.relpath(root, src_dir)
            target_root = os.path.join(dst_dir, rel) if rel != "." else dst_dir
            os.makedirs(target_root, exist_ok=True)
            for fname in files:
                s = os.path.join(root, fname)
                d = os.path.join(target_root, fname)
                try:
                    shutil.copy2(s, d)
                    size = os.path.getsize(d)
                    digest = "" if self.no_hash else sha256_file(d)
                    self.manifest.add(category, s, d, size, digest, "copied")
                    self.stats["copied"] += 1
                except Exception as e:
                    self.logger.warning(f"[{category}] Failed to copy {s}: {e}")
                    self.manifest.add(category, s, d, 0, "", "error", str(e))
                    self.stats["errors"] += 1
        self.logger.info(f"[+] [{category}] Collected directory: {src_dir}")

    def list_users(self):
        user_dir = self.src("Users")
        if not os.path.isdir(user_dir):
            return []
        return [u for u in os.listdir(user_dir) if os.path.isdir(os.path.join(user_dir, u))]

    # ---------------------------------------------------------------- #
    # Artifact definitions
    # ---------------------------------------------------------------- #
    def run_all(self):
        self.event_logs()
        self.registry_hives()
        self.user_registry_hives()
        self.prefetch()
        self.amcache()
        self.scheduled_tasks()
        self.recent_and_jumplists()
        self.firewall_logs()
        self.memory_dump()
        self.pagefile_hiberfil()
        self.iis_logs()
        self.defender()
        self.wmi_logs()
        self.bitlocker_logs()
        self.wer_logs()
        self.powershell_transcripts()
        self.powershell_history()
        self.srum()
        self.ntfs_metadata()
        self.recycle_bin()
        self.startup_items()
        self.windows_update_logs()
        self.setupapi_logs()
        self.group_policy_logs()
        self.hosts_file()
        self.rdp_bitmap_cache()
        self.browser_artifacts()
        self.business_central()
        self.sql_server()
        self.redstor_backup()
        self.installed_software_inventory()

    def event_logs(self):
        self.collect("EventLogs", self.src("Windows", "System32", "winevt", "Logs"),
                      self.dst("EventLogs"))

    def registry_hives(self):
        for hive in ["SAM", "SECURITY", "SOFTWARE", "SYSTEM", "DEFAULT"]:
            self.collect("RegistryHives", self.src("Windows", "System32", "config", hive),
                          self.dst("RegistryHives", f"{hive}.hive"), recursive=False)
            # Also grab transaction logs / backups if present
            for suffix in [".LOG1", ".LOG2"]:
                self.collect("RegistryHives",
                              self.src("Windows", "System32", "config", hive + suffix),
                              self.dst("RegistryHives", f"{hive}{suffix}"), recursive=False)
        self.collect("RegistryHives", self.src("Windows", "System32", "config", "RegBack"),
                      self.dst("RegistryHives", "RegBack"))

    def user_registry_hives(self):
        for user in self.list_users():
            user_path = self.src("Users", user)
            ntuser = os.path.join(user_path, "NTUSER.DAT")
            usrclass = os.path.join(user_path, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")
            self.collect("UserHives", ntuser, self.dst("UserHives", f"{user}_NTUSER.DAT"), recursive=False)
            self.collect("UserHives", usrclass, self.dst("UserHives", f"{user}_UsrClass.dat"), recursive=False)

    def prefetch(self):
        self.collect("Prefetch", self.src("Windows", "Prefetch"), self.dst("Prefetch"))

    def amcache(self):
        self.collect("Amcache", self.src("Windows", "AppCompat", "Programs", "Amcache.hve"),
                      self.dst("Amcache.hve"), recursive=False)
        self.collect("Amcache", self.src("Windows", "AppCompat", "Programs", "RecentFileCache.bcf"),
                      self.dst("RecentFileCache.bcf"), recursive=False)

    def scheduled_tasks(self):
        self.collect("ScheduledTasks", self.src("Windows", "System32", "Tasks"),
                      self.dst("ScheduledTasks"))

    def recent_and_jumplists(self):
        for user in self.list_users():
            recent_path = self.src("Users", user, "AppData", "Roaming", "Microsoft", "Windows", "Recent")
            self.collect("RecentFiles", recent_path, self.dst("RecentFiles", user))

            jumplist_auto = os.path.join(recent_path, "AutomaticDestinations")
            jumplist_custom = os.path.join(recent_path, "CustomDestinations")
            self.collect("JumpLists", jumplist_auto, self.dst("JumpLists", user, "AutomaticDestinations"))
            self.collect("JumpLists", jumplist_custom, self.dst("JumpLists", user, "CustomDestinations"))

    def firewall_logs(self):
        self.collect("FirewallLogs", self.src("Windows", "System32", "LogFiles", "Firewall"),
                      self.dst("FirewallLogs"))

    def memory_dump(self):
        self.collect("MemoryDump", self.src("Windows", "Memory.dmp"), self.dst("Memory.dmp"), recursive=False)
        self.collect("MemoryDump", self.src("Windows", "Minidump"), self.dst("Minidump"))
        self.collect("MemoryDump", self.src("Windows", "LiveKernelReports"), self.dst("LiveKernelReports"))

    def pagefile_hiberfil(self):
        # These are typically huge; collected only if explicitly not skipped.
        self.collect("PagingFiles", self.src("pagefile.sys"), self.dst("pagefile.sys"), recursive=False)
        self.collect("PagingFiles", self.src("hiberfil.sys"), self.dst("hiberfil.sys"), recursive=False)
        self.collect("PagingFiles", self.src("swapfile.sys"), self.dst("swapfile.sys"), recursive=False)

    def iis_logs(self):
        self.collect("IISLogs", self.src("inetpub", "logs", "LogFiles"), self.dst("IISLogs"))

    def defender(self):
        self.collect("DefenderLogs", self.src("ProgramData", "Microsoft", "Windows Defender", "Support"),
                      self.dst("DefenderLogs"))
        self.collect("DefenderScanHistory",
                      self.src("ProgramData", "Microsoft", "Windows Defender", "Scans", "History", "Service"),
                      self.dst("Defender_ScanHistory"))
        self.collect("DefenderQuarantine",
                      self.src("ProgramData", "Microsoft", "Windows Defender", "LocalCopy"),
                      self.dst("Defender_Quarantine"))
        self.collect("DefenderATP",
                      self.src("ProgramData", "Microsoft", "Windows Defender Advanced Threat Protection"),
                      self.dst("DefenderATP_Logs"))

    def wmi_logs(self):
        self.collect("WMILogs", self.src("Windows", "System32", "wbem", "Logs"), self.dst("WMILogs"))
        self.collect("WMIRepository", self.src("Windows", "System32", "wbem", "Repository"),
                      self.dst("WMIRepository"))

    def bitlocker_logs(self):
        self.collect("BitlockerLogs", self.src("Windows", "System32", "LogFiles", "Bitlocker"),
                      self.dst("BitlockerLogs"))

    def wer_logs(self):
        self.collect("WERLogs", self.src("ProgramData", "Microsoft", "Windows", "WER"), self.dst("WERLogs"))

    def powershell_transcripts(self):
        self.collect("PowerShellTranscripts",
                      self.src("Windows", "System32", "WindowsPowerShell", "v1.0", "transcription"),
                      self.dst("PowerShellTranscripts"))

    def powershell_history(self):
        for user in self.list_users():
            hist = self.src("Users", user, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell",
                             "PSReadLine", "ConsoleHost_history.txt")
            self.collect("PowerShellHistory", hist,
                          self.dst("PowerShellHistory", f"{user}_ConsoleHost_history.txt"), recursive=False)

    def srum(self):
        # System Resource Usage Monitor DB - network/process usage over time
        self.collect("SRUM", self.src("Windows", "System32", "sru"), self.dst("SRUM"))

    def ntfs_metadata(self):
        # Filesystem journal / MFT - valuable for timeline & anti-forensic detection
        for name in ["$MFT", "$LogFile", "$UsnJrnl", "$Boot", "$Secure"]:
            self.collect("NTFSMetadata", self.src(name), self.dst("NTFSMetadata", name.lstrip("$")),
                         recursive=False)

    def recycle_bin(self):
        self.collect("RecycleBin", self.src("$Recycle.Bin"), self.dst("RecycleBin"))

    def startup_items(self):
        common_startup = self.src("ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
        self.collect("StartupItems", common_startup, self.dst("StartupItems", "AllUsers"))
        for user in self.list_users():
            user_startup = self.src("Users", user, "AppData", "Roaming", "Microsoft", "Windows",
                                     "Start Menu", "Programs", "StartUp")
            self.collect("StartupItems", user_startup, self.dst("StartupItems", user))

    def windows_update_logs(self):
        self.collect("WindowsUpdateLogs", self.src("Windows", "SoftwareDistribution", "DataStore", "Logs"),
                      self.dst("WindowsUpdateLogs"))
        self.collect("WindowsUpdateLogs", self.src("Windows", "WindowsUpdate.log"),
                      self.dst("WindowsUpdateLogs", "WindowsUpdate.log"), recursive=False)

    def setupapi_logs(self):
        self.collect("SetupAPILogs", self.src("Windows", "inf", "setupapi.dev.log"),
                      self.dst("SetupAPILogs", "setupapi.dev.log"), recursive=False)
        self.collect("SetupAPILogs", self.src("Windows", "inf", "setupapi.app.log"),
                      self.dst("SetupAPILogs", "setupapi.app.log"), recursive=False)

    def group_policy_logs(self):
        self.collect("GroupPolicyLogs", self.src("Windows", "debug", "usermode", "gpresult.log"),
                      self.dst("GroupPolicyLogs", "gpresult.log"), recursive=False)
        self.collect("GroupPolicyLogs", self.src("Windows", "System32", "GroupPolicy"),
                      self.dst("GroupPolicy"))

    def hosts_file(self):
        self.collect("NetworkConfig", self.src("Windows", "System32", "drivers", "etc", "hosts"),
                      self.dst("NetworkConfig", "hosts"), recursive=False)

    def rdp_bitmap_cache(self):
        for user in self.list_users():
            cache_path = self.src("Users", user, "AppData", "Local", "Microsoft", "Terminal Server Client",
                                   "Cache")
            self.collect("RDPCache", cache_path, self.dst("RDPCache", user))

    def browser_artifacts(self):
        for user in self.list_users():
            # Chrome / Edge (Chromium-based) - History, Cookies, Login Data, Cache (SQLite DBs)
            chromium_paths = {
                "Chrome": self.src("Users", user, "AppData", "Local", "Google", "Chrome", "User Data",
                                    "Default"),
                "Edge": self.src("Users", user, "AppData", "Local", "Microsoft", "Edge", "User Data",
                                  "Default"),
            }
            for browser, path in chromium_paths.items():
                for artifact in ["History", "Cookies", "Login Data", "Web Data", "Bookmarks"]:
                    self.collect("BrowserArtifacts", os.path.join(path, artifact),
                                 self.dst("BrowserArtifacts", user, browser, artifact), recursive=False)
            # Firefox - profiles.ini driven; collect whole profile dir if present
            ff_profiles = self.src("Users", user, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
            self.collect("BrowserArtifacts", ff_profiles, self.dst("BrowserArtifacts", user, "Firefox"))

    def business_central(self):
        self.collect("BusinessCentral", self.src("Program Files", "Microsoft Dynamics 365 Business Central"),
                      self.dst("BusinessCentral_ProgramFiles"))
        self.collect("BusinessCentral",
                      self.src("Program Files (x86)", "Microsoft Dynamics 365 Business Central"),
                      self.dst("BusinessCentral_ProgramFiles_x86"))
        self.collect("BusinessCentral",
                      self.src("ProgramData", "Microsoft", "Microsoft Dynamics 365 Business Central"),
                      self.dst("BusinessCentral_Data"))

    def sql_server(self):
        self.collect("SQLServer", self.src("Program Files", "Microsoft SQL Server"),
                      self.dst("SQLServer_ProgramFiles"))
        self.collect("SQLServer", self.src("Program Files (x86)", "Microsoft SQL Server"),
                      self.dst("SQLServer_ProgramFiles_x86"))
        self.collect("SQLServer", self.src("ProgramData", "Microsoft", "Microsoft SQL Server"),
                      self.dst("SQLServer_Data"))

    def redstor_backup(self):
        self.collect("RedstorBackup", self.src("Program Files", "Redstor Pro", "Backup Client", "log"),
                      self.dst("Redstor_Logs"))
        self.collect("RedstorBackup", self.src("ProgramData", "Redstor Pro", "Backup Client", "log"),
                      self.dst("Redstor_DataLogs"))
        self.collect("RedstorBackup", self.src("Program Files", "Redstor Pro", "Backup Client"),
                      self.dst("Redstor_Config"))
        self.collect("RedstorBackup", self.src("Program Files", "Redstor", "BackupPro"),
                      self.dst("Redstor_Pro"))
        self.collect("RedstorBackup", self.src("Program Files (x86)", "Redstor Pro", "Backup Client"),
                      self.dst("Redstor_Pro_x86"))

    def installed_software_inventory(self):
        # Uninstall registry hives already captured via SOFTWARE hive; also grab
        # Program Files directory listing for a quick inventory (not full copy).
        if not self._category_enabled("InstalledSoftware"):
            return
        inventory = {"ProgramFiles": [], "ProgramFilesX86": [], "ProgramData": []}
        for key, folder in [("ProgramFiles", "Program Files"),
                             ("ProgramFilesX86", "Program Files (x86)"),
                             ("ProgramData", "ProgramData")]:
            p = self.src(folder)
            if os.path.isdir(p):
                try:
                    inventory[key] = sorted(os.listdir(p))
                except Exception as e:
                    self.logger.warning(f"Could not list {p}: {e}")
        if self.dry_run:
            self.logger.info("[DRY-RUN][InstalledSoftware] Would write software inventory listing.")
            return
        out_path = self.dst("InstalledSoftware_Inventory.json")
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(inventory, f, indent=2)
        self.logger.info(f"[+] [InstalledSoftware] Wrote top-level software inventory: {out_path}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args():
    parser = argparse.ArgumentParser(
        prog="logscollector",
        description="Forensic artifact/log collector for offline (mounted, read-only) Windows disk images.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  logscollector.py -s /mnt/case01/APP -o /cases/case01/collection
  logscollector.py -s /mnt/case01/APP -o /cases/case01/collection --skip PagingFiles,MemoryDump
  logscollector.py -s /mnt/case01/APP -o /cases/case01/collection --only EventLogs,RegistryHives --dry-run
""",
    )
    parser.add_argument("-s", "--source", required=True,
                         help="Path to the mounted Windows volume root (the artifact's mount point).")
    parser.add_argument("-o", "--output", required=True,
                         help="Directory to write collected artifacts and manifest to.")
    parser.add_argument("--case-id", default=None, help="Case identifier, recorded in the manifest header.")
    parser.add_argument("--examiner", default=None, help="Examiner name, recorded in the manifest header.")
    parser.add_argument("--allow-unmounted", action="store_true",
                         help="Proceed even if --source does not appear to be a mount point in /proc/mounts.")
    parser.add_argument("--allow-rw", action="store_true",
                         help="Proceed even if the source mount is read-write (NOT recommended for evidence).")
    parser.add_argument("--no-hash", action="store_true",
                         help="Skip SHA256 hashing of collected files (faster, less forensically rigorous).")
    parser.add_argument("--dry-run", action="store_true",
                         help="List what would be collected without copying anything.")
    parser.add_argument("--skip", default="",
                         help="Comma-separated list of category names to skip (e.g. PagingFiles,MemoryDump).")
    parser.add_argument("--only", default="",
                         help="Comma-separated list of category names to collect exclusively.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose/debug logging.")
    parser.add_argument("--no-banner", action="store_true", help="Suppress the banner on startup.")
    return parser.parse_args()


def main():
    args = parse_args()

    os.makedirs(args.output, exist_ok=True)

    #if not args.no_banner:
    #    print(BANNER)

    logger = setup_logging(args.output, verbose=args.verbose)
    logger.info(f"logscollector v{TOOL_VERSION} starting")
    if args.case_id:
        logger.info(f"Case ID: {args.case_id}")
    if args.examiner:
        logger.info(f"Examiner: {args.examiner}")
    logger.info(f"Source (mount point): {args.source}")
    logger.info(f"Output directory: {args.output}")

    if not validate_source(args.source, require_ro=not args.allow_rw,
                            allow_missing_mount_check=args.allow_unmounted, logger=logger):
        logger.error("Source validation failed. Aborting. Use --allow-unmounted / --allow-rw to override "
                     "if you understand the forensic implications.")
        sys.exit(1)

    skip_categories = [c.strip() for c in args.skip.split(",") if c.strip()]
    only_categories = [c.strip() for c in args.only.split(",") if c.strip()]

    manifest = Manifest()
    collector = ArtifactCollector(
        source_root=args.source,
        output_dir=args.output,
        logger=logger,
        manifest=manifest,
        dry_run=args.dry_run,
        no_hash=args.no_hash,
        skip_categories=skip_categories,
        only_categories=only_categories,
    )

    start = time.time()
    collector.run_all()
    elapsed = time.time() - start

    if not args.dry_run:
        json_path, csv_path = manifest.write(args.output)
        logger.info(f"Manifest written: {json_path}")
        logger.info(f"Manifest written: {csv_path}")

    logger.info(
        f"Done in {elapsed:.1f}s. Copied={collector.stats['copied']} "
        f"Missing={collector.stats['missing']} Errors={collector.stats['errors']}"
    )
    print("\n[+] Forensic artifacts collection complete.")


if __name__ == "__main__":
    main()
