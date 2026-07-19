"""
Tests for APK Security MCP Server.
"""

import asyncio
import os
import zipfile

import pytest

from apk_security_mcp.analyzer import AnalysisResult, APKAnalyzer
from apk_security_mcp.config import Config


class TestConfig:
    """Test configuration loading."""

    def test_default_config(self):
        """Test default configuration values."""
        config = Config()
        assert config.host == "127.0.0.1"
        assert config.port == 8000
        assert config.log_level == "INFO"
        assert config.max_apk_size_mb == 500

    def test_config_from_env(self):
        """Test loading config from environment variables."""
        os.environ["MCP_HOST"] = "0.0.0.0"
        os.environ["MCP_PORT"] = "9000"
        os.environ["LOG_LEVEL"] = "DEBUG"

        config = Config.from_env()
        assert config.host == "0.0.0.0"
        assert config.port == 9000
        assert config.log_level == "DEBUG"

        # Cleanup
        del os.environ["MCP_HOST"]
        del os.environ["MCP_PORT"]
        del os.environ["LOG_LEVEL"]


class TestAnalysisResult:
    """Test AnalysisResult dataclass."""

    def test_result_creation(self):
        """Test creating an analysis result."""
        result = AnalysisResult(apk_path="/test.apk", success=True)
        assert result.apk_path == "/test.apk"
        assert result.success is True
        assert result.findings == []
        assert result.permissions == []
        assert result.vulnerabilities == []

    def test_result_to_dict(self):
        """Test converting result to dictionary."""
        result = AnalysisResult(apk_path="/test.apk", success=True, metadata={"test": "value"})
        d = result.to_dict()
        assert d["apk_path"] == "/test.apk"
        assert d["success"] is True
        assert d["metadata"]["test"] == "value"


class TestAPKAnalyzer:
    """Test APK analyzer functionality."""

    @pytest.fixture
    def analyzer(self, tmp_path):
        """Create analyzer instance with temp directory."""
        # Create a temp dir for the analyzer
        temp_dir = tmp_path / "analysis"
        temp_dir.mkdir()
        analyzer = APKAnalyzer()
        analyzer.config.temp_dir = str(temp_dir)
        return analyzer

    @pytest.fixture
    def sample_apk(self, tmp_path):
        """Create a minimal sample APK file."""
        apk_path = tmp_path / "test.apk"

        # Create a minimal valid ZIP file (APK is a ZIP)
        with zipfile.ZipFile(apk_path, "w") as zf:
            # Add minimal AndroidManifest.xml
            manifest = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.test.app"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33" />
    <application
        android:label="Test App"
        android:debuggable="false"
        android:allowBackup="true">
        <activity android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>"""
            zf.writestr("AndroidManifest.xml", manifest)

        return str(apk_path)

    @pytest.mark.asyncio
    async def test_validate_apk(self, analyzer, sample_apk):
        """Test APK validation."""
        result = await analyzer._validate_apk(sample_apk)
        assert result is True

    @pytest.mark.asyncio
    async def test_validate_nonexistent_apk(self, analyzer):
        """Test validation of non-existent APK."""
        result = await analyzer._validate_apk("/nonexistent/file.apk")
        assert result is False

    @pytest.mark.asyncio
    async def test_extract_apk(self, analyzer, sample_apk):
        """Test APK extraction."""
        from apk_security_mcp.analyzer import AnalysisResult

        result = AnalysisResult(apk_path=sample_apk, success=False)
        await analyzer._extract_apk(sample_apk, result)

        # temp_dir is set during extraction
        assert analyzer.temp_dir is not None or os.path.exists(
            result.metadata.get("extraction_path", "")
        )
        extraction_path = result.metadata.get("extraction_path")
        assert extraction_path is not None
        assert os.path.exists(os.path.join(extraction_path, "AndroidManifest.xml"))

    @pytest.mark.asyncio
    async def test_analyze_manifest(self, analyzer, sample_apk):
        """Test manifest analysis."""
        from apk_security_mcp.analyzer import AnalysisResult

        # First extract the APK
        result = AnalysisResult(apk_path=sample_apk, success=False)
        await analyzer._extract_apk(sample_apk, result)

        # Set temp_dir from extraction result if needed
        if not analyzer.temp_dir and result.metadata.get("extraction_path"):
            analyzer.temp_dir = result.metadata["extraction_path"]

        # Then analyze manifest
        await analyzer._analyze_manifest(result)

        assert result.manifest is not None
        assert result.manifest.get("package") == "com.test.app"

    @pytest.mark.asyncio
    async def test_scan_permissions(self, analyzer, sample_apk):
        """Test permission scanning."""
        from apk_security_mcp.analyzer import AnalysisResult

        # Extract and analyze manifest first
        result = AnalysisResult(apk_path=sample_apk, success=False)
        await analyzer._extract_apk(sample_apk, result)

        # Set temp_dir from extraction result if needed
        if not analyzer.temp_dir and result.metadata.get("extraction_path"):
            analyzer.temp_dir = result.metadata["extraction_path"]

        await analyzer._analyze_manifest(result)

        # Scan permissions
        await analyzer._scan_permissions(result)

        # Should find no dangerous permissions in minimal manifest
        assert isinstance(result.permissions, list)

    @pytest.mark.asyncio
    async def test_full_analysis(self, analyzer, sample_apk):
        """Test full APK analysis."""
        result = await analyzer.analyze(sample_apk)

        assert result.apk_path == sample_apk
        assert result.success is True or len(result.errors) == 0
        assert result.manifest is not None
        assert isinstance(result.permissions, list)
        assert isinstance(result.vulnerabilities, list)
        assert result.scan_duration > 0


class TestSecurityPatterns:
    """Test security pattern detection."""

    def test_secret_patterns_compile(self):
        """Test that secret patterns are valid regex."""
        import re

        config = Config()

        for pattern in config.secret_patterns:
            # Should not raise exception
            re.compile(pattern)

    def test_dangerous_permissions_list(self):
        """Test dangerous permissions list."""
        config = Config()

        assert len(config.dangerous_permissions) > 0
        assert "android.permission.READ_SMS" in config.dangerous_permissions
        assert "android.permission.CAMERA" in config.dangerous_permissions


class TestServerTools:
    """Test MCP server tool definitions."""

    def test_tools_list_structure(self):
        """Test that tools can be listed."""
        from apk_security_mcp.server import list_tools

        # This should not raise
        tools = asyncio.run(list_tools())

        assert isinstance(tools, list)
        assert len(tools) > 0

        # Check each tool has required fields
        for tool in tools:
            assert hasattr(tool, "name")
            assert hasattr(tool, "description")
            assert hasattr(tool, "inputSchema")

    def test_tool_names(self):
        """Test expected tool names are present."""
        from apk_security_mcp.server import list_tools

        tools = asyncio.run(list_tools())
        tool_names = [t.name for t in tools]

        expected_tools = [
            "analyze_apk",
            "extract_manifest",
            "scan_permissions",
            "find_hardcoded_secrets",
            "check_certificate",
            "analyze_components",
            "detect_ssl_issues",
            "decompile_apk",
            "generate_report",
            "get_security_recommendations",
        ]

        for expected in expected_tools:
            assert expected in tool_names, f"Missing tool: {expected}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
