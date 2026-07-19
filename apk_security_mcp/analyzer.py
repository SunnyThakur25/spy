"""
Core analysis engine for APK security testing.
Provides static analysis, decompilation, and vulnerability detection capabilities.
"""

import asyncio
import logging
import os
import re
import shutil
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from .config import config

logger = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    """Container for analysis results."""

    apk_path: str
    success: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    permissions: list[dict[str, Any]] = field(default_factory=list)
    components: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    secrets: list[dict[str, Any]] = field(default_factory=list)
    certificate_info: dict[str, Any] | None = None
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    scan_duration: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "apk_path": self.apk_path,
            "success": self.success,
            "findings": self.findings,
            "manifest": self.manifest,
            "permissions": self.permissions,
            "components": self.components,
            "secrets": self.secrets,
            "certificate_info": self.certificate_info,
            "vulnerabilities": self.vulnerabilities,
            "errors": self.errors,
            "metadata": self.metadata,
            "scan_duration": self.scan_duration,
        }


class APKAnalyzer:
    """Main APK analysis engine."""

    def __init__(self):
        self.config = config
        self.temp_dir = None
        self.decompiled_path = None
        self.executor = ThreadPoolExecutor(max_workers=self.config.max_workers)

    async def analyze(self, apk_path: str) -> AnalysisResult:
        """Perform comprehensive APK security analysis."""
        start_time = datetime.now()
        result = AnalysisResult(apk_path=apk_path, success=False)

        try:
            # Validate APK file
            if not await self._validate_apk(apk_path):
                result.errors.append("Invalid or inaccessible APK file")
                return result

            # Create temporary working directory
            self.temp_dir = tempfile.mkdtemp(prefix="apk_analysis_", dir=self.config.temp_dir)
            logger.info(f"Created temp directory: {self.temp_dir}")

            # Extract APK contents
            await self._extract_apk(apk_path, result)

            # Decompile APK
            decompile_success = await self._decompile_apk(apk_path, result)

            # Analyze manifest
            await self._analyze_manifest(result)

            # Scan permissions
            await self._scan_permissions(result)

            # Analyze components
            await self._analyze_components(result)

            # Find hardcoded secrets
            if self.config.enable_deep_scan and decompile_success:
                await self._find_secrets(result)

            # Check certificate
            await self._check_certificate(apk_path, result)

            # Detect vulnerabilities
            await self._detect_vulnerabilities(result)

            # Collect metadata
            await self._collect_metadata(apk_path, result)

            result.success = len(result.errors) == 0

        except Exception as e:
            logger.exception(f"Analysis failed: {e}")
            result.errors.append(f"Analysis error: {str(e)}")
        finally:
            # Cleanup
            end_time = datetime.now()
            result.scan_duration = (end_time - start_time).total_seconds()
            await self._cleanup()

        return result

    async def _validate_apk(self, apk_path: str) -> bool:
        """Validate APK file exists and is accessible."""
        path = Path(apk_path)
        if not path.exists():
            logger.error(f"APK file not found: {apk_path}")
            return False

        if path.stat().st_size > self.config.max_apk_size_mb * 1024 * 1024:
            logger.error(f"APK too large: {path.stat().st_size} bytes")
            return False

        # Check if it's a valid ZIP file
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                zf.testzip()
            return True
        except zipfile.BadZipFile:
            logger.error("Invalid ZIP file")
            return False

    async def _extract_apk(self, apk_path: str, result: AnalysisResult) -> None:
        """Extract APK contents to temporary directory."""
        try:
            # Create temp dir if not already created
            if not self.temp_dir:
                self.temp_dir = tempfile.mkdtemp(prefix="apk_analysis_", dir=self.config.temp_dir)

            with zipfile.ZipFile(apk_path, "r") as zf:
                zf.extractall(self.temp_dir)
            logger.info(f"Extracted APK to {self.temp_dir}")
            result.metadata["extraction_path"] = self.temp_dir
        except Exception as e:
            logger.error(f"Extraction failed: {e}")
            result.errors.append(f"Extraction error: {str(e)}")

    async def _decompile_apk(self, apk_path: str, result: AnalysisResult) -> bool:
        """Decompile APK using jadx."""
        try:
            self.decompiled_path = os.path.join(self.temp_dir, "decompiled")

            # Try jadx first
            jadx_cmd = [
                self.config.jadx_path or "jadx",
                "-d",
                self.decompiled_path,
                "-j",
                str(self.config.max_workers),
                "--no-replace-consts",
                "--show-bad-code",
                apk_path,
            ]

            process = await asyncio.create_subprocess_exec(
                *jadx_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                logger.info(f"Decompiled APK to {self.decompiled_path}")
                result.metadata["decompiled_path"] = self.decompiled_path
                return True
            else:
                logger.warning(f"Jadx failed: {stderr.decode()}")

        except FileNotFoundError:
            logger.warning("jadx not found, skipping decompilation")
        except Exception as e:
            logger.error(f"Decompilation error: {e}")

        return False

    async def _analyze_manifest(self, result: AnalysisResult) -> None:
        """Parse and analyze AndroidManifest.xml."""
        manifest_paths = [
            os.path.join(self.temp_dir, "AndroidManifest.xml"),
            (
                os.path.join(self.decompiled_path, "AndroidManifest.xml")
                if self.decompiled_path
                else None
            ),
        ]

        for manifest_path in manifest_paths:
            if not manifest_path or not os.path.exists(manifest_path):
                continue

            try:
                # Try to parse as XML
                tree = ET.parse(manifest_path)
                root = tree.getroot()

                manifest_data = {
                    "package": root.get("package", "unknown"),
                    "version_name": root.get(
                        "{http://schemas.android.com/apk/res/android}versionName", "unknown"
                    ),
                    "version_code": root.get(
                        "{http://schemas.android.com/apk/res/android}versionCode", "unknown"
                    ),
                    "min_sdk": root.get(
                        "{http://schemas.android.com/apk/res/android}minSdkVersion", "unknown"
                    ),
                    "target_sdk": root.get(
                        "{http://schemas.android.com/apk/res/android}targetSdkVersion", "unknown"
                    ),
                }

                # Extract application info
                app_elem = root.find("application")
                if app_elem is not None:
                    manifest_data["app_name"] = app_elem.get(
                        "{http://schemas.android.com/apk/res/android}label", "unknown"
                    )
                    manifest_data["debuggable"] = app_elem.get(
                        "{http://schemas.android.com/apk/res/android}debuggable", "false"
                    )
                    manifest_data["allow_backup"] = app_elem.get(
                        "{http://schemas.android.com/apk/res/android}allowBackup", "true"
                    )
                    manifest_data["network_security_config"] = app_elem.get(
                        "{http://schemas.android.com/apk/res/android}networkSecurityConfig", None
                    )

                result.manifest = manifest_data
                logger.info(f"Parsed manifest for package: {manifest_data['package']}")
                return

            except Exception as e:
                logger.warning(f"Failed to parse manifest: {e}")
                # Try binary manifest parsing
                await self._parse_binary_manifest(manifest_path, result)
                return

        result.errors.append("Could not find or parse AndroidManifest.xml")

    async def _parse_binary_manifest(self, manifest_path: str, result: AnalysisResult) -> None:
        """Attempt to parse binary AndroidManifest.xml using apktool."""
        try:
            apktool_cmd = [
                self.config.apktool_path or "apktool",
                "d",
                "-f",
                "-o",
                os.path.join(self.temp_dir, "apktool_output"),
                manifest_path.replace("AndroidManifest.xml", "")[:-1],  # Get APK path
            ]

            process = await asyncio.create_subprocess_exec(
                *apktool_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()

            # Try to read the decoded manifest
            decoded_manifest = os.path.join(self.temp_dir, "apktool_output", "AndroidManifest.xml")
            if os.path.exists(decoded_manifest):
                with open(decoded_manifest) as f:
                    result.manifest = {"raw_content": f.read()[:10000]}  # Limit size

        except Exception as e:
            logger.error(f"Apktool parsing failed: {e}")
            result.errors.append(f"Manifest parsing error: {str(e)}")

    async def _scan_permissions(self, result: AnalysisResult) -> None:
        """Scan and categorize Android permissions."""
        if not result.manifest:
            return

        # Find all permission elements
        manifest_paths = [
            os.path.join(self.temp_dir, "AndroidManifest.xml"),
            (
                os.path.join(self.decompiled_path, "AndroidManifest.xml")
                if self.decompiled_path
                else None
            ),
        ]

        for manifest_path in manifest_paths:
            if not manifest_path or not os.path.exists(manifest_path):
                continue

            try:
                tree = ET.parse(manifest_path)
                root = tree.getroot()

                for perm_elem in root.findall("uses-permission"):
                    perm_name = perm_elem.get(
                        "{http://schemas.android.com/apk/res/android}name", ""
                    )

                    if not perm_name:
                        continue

                    is_dangerous = perm_name in self.config.dangerous_permissions
                    is_normal = perm_name.startswith("android.permission.") and not is_dangerous

                    permission_info = {
                        "name": perm_name,
                        "dangerous": is_dangerous,
                        "normal": is_normal,
                        "custom": not perm_name.startswith("android.permission."),
                    }

                    result.permissions.append(permission_info)

                logger.info(f"Found {len(result.permissions)} permissions")
                return

            except Exception as e:
                logger.warning(f"Permission scan error: {e}")

    async def _analyze_components(self, result: AnalysisResult) -> None:
        """Analyze Android app components for security issues."""
        manifest_paths = [
            os.path.join(self.temp_dir, "AndroidManifest.xml"),
            (
                os.path.join(self.decompiled_path, "AndroidManifest.xml")
                if self.decompiled_path
                else None
            ),
        ]

        component_types = {
            "activity": "activity",
            "service": "service",
            "receiver": "receiver",
            "provider": "provider",
        }

        for manifest_path in manifest_paths:
            if not manifest_path or not os.path.exists(manifest_path):
                continue

            try:
                tree = ET.parse(manifest_path)
                root = tree.getroot()
                app_elem = root.find("application")

                if app_elem is None:
                    continue

                for tag, component_type in component_types.items():
                    components = []
                    for comp_elem in app_elem.findall(tag):
                        comp_name = comp_elem.get(
                            "{http://schemas.android.com/apk/res/android}name", ""
                        )
                        if not comp_name:
                            continue

                        exported = comp_elem.get(
                            "{http://schemas.android.com/apk/res/android}exported", None
                        )
                        enabled = comp_elem.get(
                            "{http://schemas.android.com/apk/res/android}enabled", "true"
                        )

                        # Check for intent filters (indicates exported)
                        intent_filter = comp_elem.find("intent-filter")
                        is_exported = exported == "true" or (
                            exported is None and intent_filter is not None
                        )

                        component_info = {
                            "name": comp_name,
                            "type": component_type,
                            "exported": is_exported,
                            "enabled": enabled == "true",
                            "has_intent_filter": intent_filter is not None,
                        }

                        # Provider-specific checks
                        if tag == "provider":
                            grant_uri_permissions = comp_elem.get(
                                "{http://schemas.android.com/apk/res/android}grantUriPermissions",
                                "false",
                            )
                            component_info["grant_uri_permissions"] = (
                                grant_uri_permissions == "true"
                            )

                            # Check for world-readable/writable
                            read_perm = comp_elem.get(
                                "{http://schemas.android.com/apk/res/android}readPermission"
                            )
                            write_perm = comp_elem.get(
                                "{http://schemas.android.com/apk/res/android}writePermission"
                            )
                            component_info["read_permission"] = read_perm
                            component_info["write_permission"] = write_perm

                        components.append(component_info)

                    result.components[component_type] = components

                logger.info(
                    f"Analyzed components: {sum(len(v) for v in result.components.values())} total"
                )
                return

            except Exception as e:
                logger.warning(f"Component analysis error: {e}")

    async def _find_secrets(self, result: AnalysisResult) -> None:
        """Search for hardcoded secrets in decompiled code."""
        if not self.decompiled_path:
            return

        try:
            secrets_found = []

            # Search in Java source files
            for root, _dirs, files in os.walk(self.decompiled_path):
                # Skip resource directories for performance
                if "resources" in root or "res" in root:
                    continue

                for file in files:
                    if not file.endswith(".java"):
                        continue

                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                        for pattern in self.config.secret_patterns:
                            matches = re.finditer(pattern, content, re.MULTILINE)
                            for match in matches:
                                secret_info = {
                                    "type": "hardcoded_secret",
                                    "file": file_path.replace(self.decompiled_path, ""),
                                    "line": content[: match.start()].count("\n") + 1,
                                    "pattern": pattern[:50],
                                    "matched_text": (
                                        match.group(0)[:100] + "..."
                                        if len(match.group(0)) > 100
                                        else match.group(0)
                                    ),
                                    "severity": "HIGH",
                                }
                                secrets_found.append(secret_info)

                    except Exception as e:
                        logger.debug(f"Error reading {file_path}: {e}")

            # Also search in resources (XML files)
            resources_path = os.path.join(self.decompiled_path, "resources")
            if os.path.exists(resources_path):
                for root, _dirs, files in os.walk(resources_path):
                    for file in files:
                        if not file.endswith(".xml"):
                            continue

                        file_path = os.path.join(root, file)
                        try:
                            with open(file_path, encoding="utf-8", errors="ignore") as f:
                                content = f.read()

                            for pattern in self.config.secret_patterns:
                                matches = re.finditer(pattern, content, re.MULTILINE)
                                for match in matches:
                                    secret_info = {
                                        "type": "hardcoded_secret",
                                        "file": file_path.replace(self.decompiled_path, ""),
                                        "line": content[: match.start()].count("\n") + 1,
                                        "pattern": pattern[:50],
                                        "matched_text": (
                                            match.group(0)[:100] + "..."
                                            if len(match.group(0)) > 100
                                            else match.group(0)
                                        ),
                                        "severity": "HIGH",
                                    }
                                    secrets_found.append(secret_info)

                        except Exception as e:
                            logger.debug(f"Error reading {file_path}: {e}")

            result.secrets = secrets_found
            logger.info(f"Found {len(secrets_found)} potential secrets")

        except Exception as e:
            logger.error(f"Secret scanning error: {e}")
            result.errors.append(f"Secret scan error: {str(e)}")

    async def _check_certificate(self, apk_path: str, result: AnalysisResult) -> None:
        """Verify APK signature and certificate information."""
        try:
            # Use apksigner if available
            apksigner_cmd = [
                self.config.apksigner_path or "apksigner",
                "verify",
                "--print-certs",
                "--verbose",
                apk_path,
            ]

            process = await asyncio.create_subprocess_exec(
                *apksigner_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            cert_info = {
                "verified": process.returncode == 0,
                "output": stdout.decode() if stdout else "",
                "errors": stderr.decode() if stderr else "",
            }

            # Parse certificate details
            output = cert_info["output"]
            if "Signer #1" in output:
                cert_info["has_signer"] = True
                # Extract SHA-256 digest if present
                sha256_match = re.search(r"SHA-256.*?([a-fA-F0-9:]{64})", output)
                if sha256_match:
                    cert_info["sha256"] = sha256_match.group(1)

            result.certificate_info = cert_info
            logger.info(
                f"Certificate verification: {'PASSED' if cert_info['verified'] else 'FAILED'}"
            )

        except FileNotFoundError:
            logger.warning("apksigner not found, skipping certificate check")
            result.certificate_info = {"verified": None, "note": "apksigner not available"}
        except Exception as e:
            logger.error(f"Certificate check error: {e}")
            result.errors.append(f"Certificate check error: {str(e)}")

    async def _detect_vulnerabilities(self, result: AnalysisResult) -> None:
        """Detect common Android security vulnerabilities."""
        vulnerabilities = []

        # Check manifest-based vulnerabilities
        if result.manifest:
            # Debuggable app
            if result.manifest.get("debuggable") == "true":
                vulnerabilities.append(
                    {
                        "type": "debuggable_app",
                        "severity": "HIGH",
                        "description": "App is debuggable, allowing runtime manipulation",
                        "recommendation": "Disable debugging in production builds",
                        "cwe": "CWE-489",
                    }
                )

            # Allow backup
            if result.manifest.get("allow_backup") == "true":
                vulnerabilities.append(
                    {
                        "type": "backup_enabled",
                        "severity": "MEDIUM",
                        "description": "App data can be backed up, potentially exposing sensitive data",
                        "recommendation": "Set allowBackup='false' unless required",
                        "cwe": "CWE-530",
                    }
                )

            # Low minimum SDK
            min_sdk = result.manifest.get("min_sdk", "0")
            if min_sdk != "unknown" and int(min_sdk) < 23:
                vulnerabilities.append(
                    {
                        "type": "low_min_sdk",
                        "severity": "MEDIUM",
                        "description": f"App supports old Android versions (minSdk={min_sdk})",
                        "recommendation": "Increase minimum SDK version to 23 or higher",
                        "cwe": "CWE-1104",
                    }
                )

        # Check permissions
        dangerous_perms = [p for p in result.permissions if p.get("dangerous")]
        if len(dangerous_perms) > 5:
            vulnerabilities.append(
                {
                    "type": "excessive_permissions",
                    "severity": "MEDIUM",
                    "description": f"App requests {len(dangerous_perms)} dangerous permissions",
                    "recommendation": "Review and minimize permission requests",
                    "cwe": "CWE-250",
                }
            )

        # Check components
        for comp_type, components in result.components.items():
            for comp in components:
                # Exported components without protection
                if comp.get("exported") and comp.get("enabled"):
                    if comp_type == "provider":
                        if not comp.get("read_permission") and not comp.get("write_permission"):
                            vulnerabilities.append(
                                {
                                    "type": "unprotected_provider",
                                    "severity": "HIGH",
                                    "description": f"Content Provider '{comp['name']}' is exported without permission protection",
                                    "recommendation": "Add read/write permissions or set exported='false'",
                                    "cwe": "CWE-276",
                                    "component": comp["name"],
                                }
                            )
                    elif comp_type == "activity":
                        if not comp.get("has_intent_filter"):
                            vulnerabilities.append(
                                {
                                    "type": "exported_activity",
                                    "severity": "LOW",
                                    "description": f"Activity '{comp['name']}' is exported without intent filter",
                                    "recommendation": "Review if this activity should be exported",
                                    "cwe": "CWE-276",
                                    "component": comp["name"],
                                }
                            )

        # Check for secrets
        if result.secrets:
            vulnerabilities.append(
                {
                    "type": "hardcoded_secrets",
                    "severity": "CRITICAL",
                    "description": f"Found {len(result.secrets)} hardcoded secrets in code",
                    "recommendation": "Remove all hardcoded credentials and use secure storage",
                    "cwe": "CWE-798",
                }
            )

        # SSL/TLS checks
        if result.manifest and not result.manifest.get("network_security_config"):
            vulnerabilities.append(
                {
                    "type": "no_network_security_config",
                    "severity": "MEDIUM",
                    "description": "No network security configuration defined",
                    "recommendation": "Implement Network Security Config for SSL/TLS pinning",
                    "cwe": "CWE-295",
                }
            )

        result.vulnerabilities = vulnerabilities
        logger.info(f"Detected {len(vulnerabilities)} vulnerabilities")

    async def _collect_metadata(self, apk_path: str, result: AnalysisResult) -> None:
        """Collect APK metadata."""
        try:
            path = Path(apk_path)
            result.metadata.update(
                {
                    "file_name": path.name,
                    "file_size": path.stat().st_size,
                    "file_size_mb": round(path.stat().st_size / (1024 * 1024), 2),
                    "analysis_timestamp": datetime.now().isoformat(),
                    "analyzer_version": "1.0.0",
                }
            )
        except Exception as e:
            logger.warning(f"Metadata collection error: {e}")

    async def _cleanup(self) -> None:
        """Clean up temporary files."""
        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
                logger.info(f"Cleaned up temp directory: {self.temp_dir}")
            except Exception as e:
                logger.warning(f"Cleanup error: {e}")

    async def decompile_only(self, apk_path: str, output_dir: str) -> bool:
        """Decompile APK to specified directory."""
        try:
            jadx_cmd = [
                self.config.jadx_path or "jadx",
                "-d",
                output_dir,
                "-j",
                str(self.config.max_workers),
                "--no-replace-consts",
                "--show-bad-code",
                apk_path,
            ]

            process = await asyncio.create_subprocess_exec(
                *jadx_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                logger.info(f"Successfully decompiled to {output_dir}")
                return True
            else:
                logger.error(f"Decompilation failed: {stderr.decode()}")
                return False

        except Exception as e:
            logger.error(f"Decompilation error: {e}")
            return False

    async def extract_manifest_only(self, apk_path: str) -> dict[str, Any] | None:
        """Extract only the manifest from APK."""
        result = AnalysisResult(apk_path=apk_path, success=False)

        try:
            self.temp_dir = tempfile.mkdtemp(prefix="apk_manifest_")
            await self._extract_apk(apk_path, result)
            await self._analyze_manifest(result)
            return result.manifest
        except Exception as e:
            logger.error(f"Manifest extraction error: {e}")
            return None
        finally:
            await self._cleanup()
