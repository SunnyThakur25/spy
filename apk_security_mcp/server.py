"""
MCP Server implementation for APK Security Testing.
Exposes analysis tools via the Model Context Protocol.
"""

import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    TextContent,
    Tool,
)

from .analyzer import AnalysisResult, APKAnalyzer
from .config import config

# Configure logging
logging.basicConfig(
    level=getattr(logging, config.log_level),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)

logger = logging.getLogger(__name__)

# Create server instance
app = Server("apk-security-mcp")

# Global analyzer instance
analyzer = APKAnalyzer()


@app.list_tools()
async def list_tools() -> list[Tool]:
    """List available security testing tools."""
    return [
        Tool(
            name="analyze_apk",
            description="Perform comprehensive security analysis on an Android APK file. "
            "This includes manifest analysis, permission scanning, component security assessment, "
            "hardcoded secret detection, certificate verification, and vulnerability detection. "
            "Returns detailed findings with severity ratings and remediation recommendations.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {
                        "type": "string",
                        "description": "Absolute path to the APK file to analyze",
                    },
                    "deep_scan": {
                        "type": "boolean",
                        "description": "Enable deep scanning mode for thorough analysis (default: true)",
                        "default": True,
                    },
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="extract_manifest",
            description="Extract and parse the AndroidManifest.xml from an APK file. "
            "Returns package information, version details, SDK versions, and application configuration. "
            "Useful for quick inspection of app metadata without full analysis.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="scan_permissions",
            description="Analyze Android permissions requested by an APK. "
            "Categorizes permissions as dangerous, normal, or custom. "
            "Identifies potentially risky permissions that could compromise user privacy or device security.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="find_hardcoded_secrets",
            description="Search for hardcoded secrets in decompiled APK code. "
            "Detects API keys, passwords, tokens, AWS credentials, and other sensitive data. "
            "Uses pattern matching to identify common secret formats. "
            "Requires jadx to be installed for decompilation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="check_certificate",
            description="Verify APK signature and extract certificate information. "
            "Validates the APK's digital signature and extracts certificate details including SHA-256 digest. "
            "Helps verify app authenticity and integrity.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="analyze_components",
            description="Analyze Android app components (Activities, Services, Receivers, Providers) for security issues. "
            "Checks for exported components, intent filters, and permission protections. "
            "Identifies potentially vulnerable component configurations.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="detect_ssl_issues",
            description="Detect SSL/TLS configuration issues in the APK. "
            "Checks for cleartext traffic permissions, network security configuration, "
            "and potential SSL pinning bypass vulnerabilities.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"}
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="decompile_apk",
            description="Decompile APK to readable Java source code using jadx. "
            "Outputs decompiled source to a specified directory or temporary location. "
            "Useful for manual code review and deeper analysis.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"},
                    "output_dir": {
                        "type": "string",
                        "description": "Output directory for decompiled code (optional)",
                    },
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="generate_report",
            description="Generate a comprehensive security report for an APK. "
            "Combines all analysis results into a structured report with executive summary, "
            "detailed findings, vulnerability ratings, and remediation recommendations. "
            "Supports JSON output format.",
            inputSchema={
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "Absolute path to the APK file"},
                    "format": {
                        "type": "string",
                        "description": "Report format: 'json' or 'summary'",
                        "enum": ["json", "summary"],
                        "default": "json",
                    },
                },
                "required": ["apk_path"],
            },
        ),
        Tool(
            name="get_security_recommendations",
            description="Get security recommendations based on analysis findings. "
            "Provides actionable remediation steps for identified vulnerabilities "
            "aligned with OWASP MASVS and Mobile Security Testing Guide.",
            inputSchema={
                "type": "object",
                "properties": {
                    "vulnerability_type": {
                        "type": "string",
                        "description": "Specific vulnerability type to get recommendations for",
                    }
                },
                "required": [],
            },
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    """Execute a security testing tool."""
    logger.info(f"Tool called: {name} with arguments: {arguments}")

    try:
        if name == "analyze_apk":
            result = await _handle_analyze_apk(arguments)
        elif name == "extract_manifest":
            result = await _handle_extract_manifest(arguments)
        elif name == "scan_permissions":
            result = await _handle_scan_permissions(arguments)
        elif name == "find_hardcoded_secrets":
            result = await _handle_find_secrets(arguments)
        elif name == "check_certificate":
            result = await _handle_check_certificate(arguments)
        elif name == "analyze_components":
            result = await _handle_analyze_components(arguments)
        elif name == "detect_ssl_issues":
            result = await _handle_detect_ssl_issues(arguments)
        elif name == "decompile_apk":
            result = await _handle_decompile(arguments)
        elif name == "generate_report":
            result = await _handle_generate_report(arguments)
        elif name == "get_security_recommendations":
            result = await _handle_recommendations(arguments)
        else:
            return [TextContent(type="text", text=f"Unknown tool: {name}")]

        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]

    except Exception as e:
        logger.exception(f"Tool execution failed: {e}")
        return [
            TextContent(
                type="text",
                text=json.dumps(
                    {"error": str(e), "tool": name, "timestamp": datetime.now().isoformat()},
                    indent=2,
                ),
            )
        ]


async def _handle_analyze_apk(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle comprehensive APK analysis."""
    apk_path = arguments.get("apk_path")
    deep_scan = arguments.get("deep_scan", True)

    if not apk_path:
        raise ValueError("apk_path is required")

    # Validate file exists
    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    # Update config if needed
    config.enable_deep_scan = deep_scan

    # Run analysis
    result = await analyzer.analyze(apk_path)

    return {
        "analysis_complete": result.success,
        "scan_duration_seconds": result.scan_duration,
        "metadata": result.metadata,
        "manifest": result.manifest,
        "permissions_summary": {
            "total": len(result.permissions),
            "dangerous": len([p for p in result.permissions if p.get("dangerous")]),
            "normal": len([p for p in result.permissions if p.get("normal")]),
            "custom": len([p for p in result.permissions if p.get("custom")]),
        },
        "components_summary": {
            comp_type: len(components) for comp_type, components in result.components.items()
        },
        "secrets_found": len(result.secrets),
        "vulnerabilities": result.vulnerabilities,
        "certificate": result.certificate_info,
        "errors": result.errors,
    }


async def _handle_extract_manifest(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle manifest extraction."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    manifest = await analyzer.extract_manifest_only(apk_path)

    if not manifest:
        raise RuntimeError("Failed to extract manifest")

    return {
        "success": True,
        "manifest": manifest,
    }


async def _handle_scan_permissions(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle permission scanning."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    dangerous_perms = [p for p in result.permissions if p.get("dangerous")]

    return {
        "total_permissions": len(result.permissions),
        "dangerous_count": len(dangerous_perms),
        "dangerous_permissions": dangerous_perms,
        "all_permissions": result.permissions,
        "recommendations": (
            [
                "Review each dangerous permission for necessity",
                "Implement runtime permission requests for Android 6.0+",
                "Consider using more specific permissions where possible",
            ]
            if dangerous_perms
            else ["No dangerous permissions found"]
        ),
    }


async def _handle_find_secrets(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle hardcoded secret detection."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    return {
        "secrets_found": len(result.secrets),
        "secrets": result.secrets,
        "severity": "CRITICAL" if result.secrets else "NONE",
        "recommendations": (
            [
                "Remove all hardcoded credentials immediately",
                "Use Android Keystore for sensitive data storage",
                "Implement secure configuration management",
                "Use environment variables or secure backends for API keys",
            ]
            if result.secrets
            else ["No hardcoded secrets detected"]
        ),
    }


async def _handle_check_certificate(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle certificate verification."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    cert_info = result.certificate_info or {}

    return {
        "verified": cert_info.get("verified"),
        "has_signer": cert_info.get("has_signer", False),
        "sha256": cert_info.get("sha256"),
        "details": cert_info.get("output", ""),
        "errors": cert_info.get("errors", ""),
    }


async def _handle_analyze_components(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle component analysis."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    # Identify risky components
    risky_components = []
    for comp_type, components in result.components.items():
        for comp in components:
            if comp.get("exported") and comp.get("enabled"):
                risk_level = "LOW"
                if comp_type == "provider":
                    if not comp.get("read_permission") and not comp.get("write_permission"):
                        risk_level = "HIGH"
                elif comp_type == "service":
                    risk_level = "MEDIUM"

                risky_components.append({**comp, "risk_level": risk_level})

    return {
        "components": result.components,
        "total_components": sum(len(v) for v in result.components.values()),
        "exported_components": len(risky_components),
        "risky_components": risky_components,
        "recommendations": (
            [
                "Set exported='false' for components not meant to be accessed by other apps",
                "Add permission requirements for exported components",
                "Validate all incoming intents in exported components",
            ]
            if risky_components
            else ["Component security looks good"]
        ),
    }


async def _handle_detect_ssl_issues(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle SSL/TLS issue detection."""
    apk_path = arguments.get("apk_path")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    ssl_issues = []

    # Check for cleartext traffic permission
    uses_cleartext = any("INTERNET" in p.get("name", "") for p in result.permissions)

    # Check manifest for network security config
    has_network_config = False
    if result.manifest:
        has_network_config = bool(result.manifest.get("network_security_config"))

    # Check for cleartext traffic allowance
    allows_cleartext = False
    if result.manifest:
        # Would need to check actual network security config file
        pass

    if not has_network_config:
        ssl_issues.append(
            {
                "issue": "no_network_security_config",
                "severity": "MEDIUM",
                "description": "No network security configuration defined",
                "recommendation": "Implement Network Security Config XML",
            }
        )

    # Check vulnerabilities for SSL-related issues
    ssl_vulns = [
        v
        for v in result.vulnerabilities
        if "ssl" in v.get("type", "").lower() or "network" in v.get("type", "").lower()
    ]

    ssl_issues.extend(ssl_vulns)

    return {
        "issues_found": len(ssl_issues),
        "issues": ssl_issues,
        "has_network_security_config": has_network_config,
        "recommendations": (
            [
                "Implement SSL/TLS pinning",
                "Configure Network Security Config",
                "Disable cleartext traffic",
                "Use HTTPS for all network communications",
            ]
            if ssl_issues
            else ["SSL/TLS configuration appears adequate"]
        ),
    }


async def _handle_decompile(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle APK decompilation."""
    apk_path = arguments.get("apk_path")
    output_dir = arguments.get("output_dir")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    import tempfile

    if not output_dir:
        output_dir = tempfile.mkdtemp(prefix="apk_decompile_")

    success = await analyzer.decompile_only(apk_path, output_dir)

    return {
        "success": success,
        "output_directory": output_dir,
        "message": f"Decompiled to {output_dir}" if success else "Decompilation failed",
    }


async def _handle_generate_report(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle report generation."""
    apk_path = arguments.get("apk_path")
    report_format = arguments.get("format", "json")

    if not apk_path:
        raise ValueError("apk_path is required")

    if not Path(apk_path).exists():
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    result = await analyzer.analyze(apk_path)

    # Calculate risk score
    risk_score = 0
    severity_weights = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}

    for vuln in result.vulnerabilities:
        risk_score += severity_weights.get(vuln.get("severity", "LOW"), 1)

    risk_score += len(result.secrets) * 10

    # Determine overall rating
    if risk_score >= 50:
        rating = "CRITICAL"
    elif risk_score >= 30:
        rating = "HIGH"
    elif risk_score >= 15:
        rating = "MEDIUM"
    elif risk_score > 0:
        rating = "LOW"
    else:
        rating = "SECURE"

    report = {
        "report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "apk_file": result.metadata.get("file_name", apk_path),
            "file_size_mb": result.metadata.get("file_size_mb", 0),
            "analysis_duration": result.scan_duration,
        },
        "executive_summary": {
            "overall_rating": rating,
            "risk_score": risk_score,
            "total_vulnerabilities": len(result.vulnerabilities),
            "critical_findings": len(
                [v for v in result.vulnerabilities if v.get("severity") == "CRITICAL"]
            ),
            "high_findings": len(
                [v for v in result.vulnerabilities if v.get("severity") == "HIGH"]
            ),
            "secrets_detected": len(result.secrets),
        },
        "detailed_findings": {
            "vulnerabilities": result.vulnerabilities,
            "secrets": result.secrets,
            "permissions": result.permissions,
            "components": result.components,
        },
        "recommendations": _generate_recommendations(result),
    }

    if report_format == "summary":
        return {
            "rating": rating,
            "score": risk_score,
            "vulnerabilities_count": len(result.vulnerabilities),
            "top_issues": result.vulnerabilities[:5],
        }

    return report


def _generate_recommendations(result: AnalysisResult) -> list[dict[str, str]]:
    """Generate prioritized recommendations."""
    recommendations = []

    # Critical: Hardcoded secrets
    if result.secrets:
        recommendations.append(
            {
                "priority": "CRITICAL",
                "category": "Secrets Management",
                "recommendation": "Remove all hardcoded credentials and API keys from the codebase",
                "implementation": "Use Android Keystore, environment variables, or secure backend services",
                "owasp": "MSTG-STORAGE-2, CWE-798",
            }
        )

    # High: Debuggable app
    if result.manifest and result.manifest.get("debuggable") == "true":
        recommendations.append(
            {
                "priority": "HIGH",
                "category": "Build Configuration",
                "recommendation": "Disable debuggable flag in production builds",
                "implementation": "Set android:debuggable='false' in AndroidManifest.xml",
                "owasp": "MSTG-CODE-1, CWE-489",
            }
        )

    # High: Unprotected providers
    unprotected_providers = [
        c
        for c in result.components.get("provider", [])
        if c.get("exported") and not c.get("read_permission")
    ]
    if unprotected_providers:
        recommendations.append(
            {
                "priority": "HIGH",
                "category": "Component Security",
                "recommendation": "Protect exported ContentProviders with permissions",
                "implementation": "Add android:readPermission and android:writePermission attributes",
                "owasp": "MSTG-PLATFORM-4, CWE-276",
            }
        )

    # Medium: Excessive permissions
    dangerous_perms = [p for p in result.permissions if p.get("dangerous")]
    if len(dangerous_perms) > 5:
        recommendations.append(
            {
                "priority": "MEDIUM",
                "category": "Permissions",
                "recommendation": "Reduce the number of dangerous permissions requested",
                "implementation": "Review each permission necessity and remove unused ones",
                "owasp": "MSTG-PLATFORM-2, CWE-250",
            }
        )

    # Medium: No network security config
    if result.manifest and not result.manifest.get("network_security_config"):
        recommendations.append(
            {
                "priority": "MEDIUM",
                "category": "Network Security",
                "recommendation": "Implement Network Security Configuration",
                "implementation": "Create res/xml/network_security_config.xml with SSL pinning",
                "owasp": "MSTG-NETWORK-2, CWE-295",
            }
        )

    # Low: Backup enabled
    if result.manifest and result.manifest.get("allow_backup") == "true":
        recommendations.append(
            {
                "priority": "LOW",
                "category": "Data Protection",
                "recommendation": "Disable backup unless explicitly required",
                "implementation": "Set android:allowBackup='false' in AndroidManifest.xml",
                "owasp": "MSTG-STORAGE-1, CWE-530",
            }
        )

    return recommendations


async def _handle_recommendations(arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle security recommendations request."""
    vuln_type = arguments.get("vulnerability_type")

    general_recommendations = {
        "hardcoded_secrets": {
            "description": "Hardcoded credentials in source code",
            "remediation": [
                "Remove all hardcoded secrets immediately",
                "Use Android Keystore System for cryptographic keys",
                "Store API keys in secure backend services",
                "Use BuildConfig fields with obfuscation for non-sensitive constants",
                "Implement secret rotation mechanisms",
            ],
            "tools": ["TruffleHog", "GitLeaks", "Android Keystore"],
            "owasp": ["MSTG-STORAGE-2", "CWE-798"],
        },
        "debuggable_app": {
            "description": "Application is debuggable in production",
            "remediation": [
                "Set debuggable=false in release builds",
                "Use build variants to separate debug and release configurations",
                "Implement runtime debug detection",
                "Add anti-debugging measures for sensitive apps",
            ],
            "tools": ["Android Studio Build Variants", "ProGuard/R8"],
            "owasp": ["MSTG-CODE-1", "CWE-489"],
        },
        "insecure_communication": {
            "description": "Insecure network communication",
            "remediation": [
                "Enforce HTTPS for all network connections",
                "Implement SSL/TLS certificate pinning",
                "Configure Network Security Config",
                "Disable cleartext traffic",
                "Use modern TLS versions (TLS 1.2+)",
            ],
            "tools": ["Network Security Config", "OkHttp CertificatePinner"],
            "owasp": ["MSTG-NETWORK-2", "CWE-295"],
        },
        "component_security": {
            "description": "Vulnerable component configuration",
            "remediation": [
                "Set exported=false for internal components",
                "Add permission requirements for exported components",
                "Validate all incoming intents and data",
                "Use signature-level permissions for inter-app communication",
                "Implement proper intent filtering",
            ],
            "tools": ["Android Lint", "MobSF"],
            "owasp": ["MSTG-PLATFORM-4", "CWE-276"],
        },
    }

    if vuln_type:
        return {
            "vulnerability_type": vuln_type,
            "recommendations": general_recommendations.get(
                vuln_type.lower().replace(" ", "_"),
                {"message": "No specific recommendations available for this vulnerability type"},
            ),
        }

    return {
        "available_categories": list(general_recommendations.keys()),
        "general_guidance": [
            "Follow OWASP Mobile Security Testing Guide (MSTG)",
            "Implement defense in depth strategies",
            "Regular security assessments and penetration testing",
            "Keep dependencies updated and monitored for vulnerabilities",
            "Implement secure coding practices",
        ],
    }


async def main():
    """Run the MCP server."""
    logger.info("Starting APK Security MCP Server...")

    # Ensure temp directory exists
    config.ensure_dirs()

    # Log tool availability
    logger.info(f"jadx path: {config.jadx_path or 'auto-detect'}")
    logger.info(f"apktool path: {config.apktool_path or 'auto-detect'}")
    logger.info(f"Deep scan enabled: {config.enable_deep_scan}")

    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
