"""
CLI entry point for APK Security MCP Server.
Allows running the server directly from command line.
"""

import argparse
import asyncio
import logging
import sys

from .config import config
from .server import main as run_server


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="APK Security Testing MCP Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m apk_security_mcp.cli
  python -m apk_security_mcp.cli --host 0.0.0.0 --port 8000
  python -m apk_security_mcp.cli --log-level DEBUG

Environment Variables:
  MCP_HOST          Server host (default: 127.0.0.1)
  MCP_PORT          Server port (default: 8000)
  LOG_LEVEL         Logging level (default: INFO)
  JADX_PATH       Path to jadx binary
  APKTOOL_PATH      Path to apktool binary
  TEMP_DIR          Temporary directory for analysis
        """,
    )

    parser.add_argument(
        "--host", type=str, default=None, help=f"Server host (default: {config.host})"
    )
    parser.add_argument(
        "--port", type=int, default=None, help=f"Server port (default: {config.port})"
    )
    parser.add_argument(
        "--log-level",
        type=str,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default=None,
        help=f"Logging level (default: {config.log_level})",
    )
    parser.add_argument("--jadx-path", type=str, default=None, help="Path to jadx binary")
    parser.add_argument("--apktool-path", type=str, default=None, help="Path to apktool binary")
    parser.add_argument(
        "--temp-dir", type=str, default=None, help="Temporary directory for analysis"
    )
    parser.add_argument("--no-deep-scan", action="store_true", help="Disable deep scanning mode")
    parser.add_argument("--version", action="version", version="%(prog)s 1.0.0")

    return parser.parse_args()


async def async_main():
    """Async main entry point."""
    args = parse_args()

    # Update config from args
    if args.host:
        config.host = args.host
    if args.port:
        config.port = args.port
    if args.log_level:
        config.log_level = args.log_level
    if args.jadx_path:
        config.jadx_path = args.jadx_path
    if args.apktool_path:
        config.apktool_path = args.apktool_path
    if args.temp_dir:
        config.temp_dir = args.temp_dir
    if args.no_deep_scan:
        config.enable_deep_scan = False

    # Ensure directories exist
    config.ensure_dirs()

    # Configure logging
    logging.basicConfig(
        level=getattr(logging, config.log_level),
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        handlers=[logging.StreamHandler(sys.stderr)],
    )

    logger = logging.getLogger(__name__)
    logger.info(f"Starting APK Security MCP Server on {config.host}:{config.port}")
    logger.info(f"Log level: {config.log_level}")
    logger.info(f"Deep scan: {'enabled' if config.enable_deep_scan else 'disabled'}")

    # Check for required tools
    import shutil

    jadx_found = shutil.which(config.jadx_path or "jadx")
    apktool_found = shutil.which(config.apktool_path or "apktool")
    apksigner_found = shutil.which(config.apksigner_path or "apksigner")

    logger.info(f"jadx: {'found' if jadx_found else 'NOT FOUND - decompilation disabled'}")
    logger.info(f"apktool: {'found' if apktool_found else 'NOT FOUND - some features limited'}")
    logger.info(
        f"apksigner: {'found' if apksigner_found else 'NOT FOUND - certificate verification disabled'}"
    )

    # Run server
    await run_server()


def main():
    """Main entry point."""
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        print("\nShutting down...")
        sys.exit(0)
    except Exception as e:
        logging.exception(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
