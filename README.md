# APK Security Testing MCP Server

A production-ready Model Context Protocol (MCP) server for comprehensive Android APK security auditing, vulnerability assessment, and penetration testing. This server integrates with Kali Linux security tools to provide AI agents with powerful APK analysis capabilities.

## Features

- **Static Analysis**: Decompile APKs, analyze manifests, inspect permissions, and examine code
- **Dynamic Analysis Support**: Integration with Frida, Objection, and runtime analysis tools
- **Vulnerability Scanning**: Automated detection of common Android security vulnerabilities
- **Manifest Analysis**: Deep inspection of AndroidManifest.xml for security misconfigurations
- **Certificate Verification**: Signature validation and certificate chain analysis
- **Component Security**: Activity, Service, Receiver, and Provider security assessment
- **Network Security**: SSL/TLS configuration, cleartext traffic detection
- **Hardcoded Secrets**: Detection of embedded credentials, API keys, and sensitive data
- **Dependency Analysis**: Third-party library vulnerability scanning
- **Compliance Checking**: OWASP MASVS, MSTG compliance verification

## Installation

### Prerequisites

```bash
# Install Java (required for jadx, apktool, keytool)
apt-get update && apt-get install -y openjdk-17-jdk

# Install Android security tools
apt-get install -y apktool jadx zipalign apksigner

# Install Python dependencies
pip install mcp pydantic asyncio aiofiles

# Optional: Install additional security tools
apt-get install -y frida-tools objection mobsf
```

### Quick Start

```bash
# Clone the repository
cd /workspace

# Run the MCP server
python -m apk_security_mcp.server
```

## Configuration

Create a `.env` file in the project root:

```env
# Server Configuration
MCP_HOST=127.0.0.1
MCP_PORT=8000
LOG_LEVEL=INFO

# Tool Paths (auto-detected if not specified)
JADX_PATH=/usr/bin/jadx
APKTOOL_PATH=/usr/bin/apktool
ZIPALIGN_PATH=/usr/bin/zipalign
APKSIGNER_PATH=/usr/bin/apksigner

# Analysis Settings
MAX_APK_SIZE_MB=500
TEMP_DIR=/tmp/apk_analysis
ENABLE_DEEP_SCAN=true
```

## Usage with AI Agents

### Claude Desktop Configuration

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "apk-security": {
      "command": "python",
      "args": ["-m", "apk_security_mcp.server"],
      "cwd": "/workspace",
      "env": {
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Available Tools

1. **analyze_apk**: Comprehensive APK security analysis
2. **extract_manifest**: Extract and parse AndroidManifest.xml
3. **scan_permissions**: Analyze dangerous and unusual permissions
4. **find_hardcoded_secrets**: Detect hardcoded credentials and API keys
5. **check_certificate**: Verify APK signature and certificate
6. **analyze_components**: Security assessment of app components
7. **detect_ssl_issues**: SSL/TLS configuration analysis
8. **scan_dependencies**: Third-party library vulnerability scan
9. **export_report**: Generate detailed security reports
10. **decompile_apk**: Decompile APK to source code

## Example Prompts

- "Analyze this APK for security vulnerabilities"
- "Check if this app has any hardcoded API keys"
- "Review the manifest for dangerous permissions"
- "Generate a security report for this APK"
- "Check if the app uses proper SSL/TLS configuration"

## Security Considerations

⚠️ **Important**: This tool is designed for legitimate security testing only. Ensure you have proper authorization before analyzing any APK files.

- Only analyze APKs you own or have explicit permission to test
- Use in isolated environments (VMs, containers)
- Handle extracted data securely
- Follow responsible disclosure practices

## License

MIT License - See LICENSE file for details

## Contributing

Contributions welcome! Please read CONTRIBUTING.md first.
