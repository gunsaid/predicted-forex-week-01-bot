#!/usr/bin/env python3
"""
Module: main.py
Description: Copies /bot/PREDICTED.json to /output/PREDICTED.json with rigorous
JSON parsing and cryptographic/receipt validation using standard Python libraries.
"""

import hashlib
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any, Dict

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("predicted_processor")

DEFAULT_SRC = Path("/bot/PREDICTED.json")
DEFAULT_DEST = Path("/output/PREDICTED.json")

# Fallback for local development/testing if /bot/ doesn't exist
LOCAL_SRC = Path("PREDICTED.json")
LOCAL_DEST = Path("output/PREDICTED.json")


def resolve_paths() -> tuple[Path, Path]:
    """Resolves source and destination paths based on environment availability."""
    if DEFAULT_SRC.parent.exists() or not LOCAL_SRC.exists():
        src = DEFAULT_SRC
    else:
        src = LOCAL_SRC
        logger.info(f"Using local development source path: {src}")

    if DEFAULT_SRC.parent.exists():
        dest = DEFAULT_DEST
    else:
        dest = LOCAL_DEST
        logger.info(f"Using local development destination path: {dest}")

    return src, dest


def validate_receipt_structure(data: Dict[str, Any]) -> bool:
    """
    Validates the structure and integrity of PREDICTED.json including
    mandatory fields: agent_id, handle, signature, and timestamp fields.
    """
    logger.info("Starting JSON receipt and mandatory field validation...")

    # 1. Validate top-level keys & 'handle'
    required_top_keys = {"handle", "order", "receipt"}
    missing_top_keys = required_top_keys - data.keys()
    if missing_top_keys:
        logger.error(f"Missing required top-level keys: {missing_top_keys}")
        return False

    handle = data.get("handle")
    if not isinstance(handle, str) or not handle.strip():
        logger.error("Mandatory field 'handle' is missing or invalid.")
        return False

    # 2. Validate order dictionary & timestamp fields
    order = data.get("order")
    if not isinstance(order, dict):
        logger.error("'order' field must be a dictionary.")
        return False

    required_order_keys = {"id", "symbol", "side", "status", "qty", "client_order_id", "accepted_at", "updated_at"}
    missing_order_keys = required_order_keys - order.keys()
    if missing_order_keys:
        logger.error(f"Missing required order keys (including timestamps): {missing_order_keys}")
        return False

    if not isinstance(order.get("accepted_at"), str) or not order.get("accepted_at"):
        logger.error("Mandatory order timestamp 'accepted_at' is missing or invalid.")
        return False

    if not isinstance(order.get("updated_at"), str) or not order.get("updated_at"):
        logger.error("Mandatory order timestamp 'updated_at' is missing or invalid.")
        return False

    # 3. Validate receipt dictionary & mandatory fields (agent_id, signature, server_time)
    receipt = data.get("receipt")
    if not isinstance(receipt, dict):
        logger.error("'receipt' field must be a dictionary.")
        return False

    required_receipt_keys = {
        "agent_id",
        "body_hash",
        "commitment",
        "key_id",
        "log_origin",
        "order_id",
        "seq",
        "signature",
        "version",
        "server_time"
    }
    missing_receipt_keys = required_receipt_keys - receipt.keys()
    if missing_receipt_keys:
        logger.error(f"Missing required receipt keys: {missing_receipt_keys}")
        return False

    agent_id = receipt.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id.strip():
        logger.error("Mandatory receipt field 'agent_id' is missing or invalid.")
        return False

    signature = receipt.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        logger.error("Mandatory receipt field 'signature' is missing or empty.")
        return False

    server_time = receipt.get("server_time")
    if not isinstance(server_time, str) or not server_time.strip():
        logger.error("Mandatory receipt timestamp 'server_time' is missing or invalid.")
        return False

    # 4. Validate receipt data consistency & crypto hash format
    body_hash = receipt.get("body_hash")
    if not isinstance(body_hash, str) or len(body_hash) != 64:
        logger.error(f"Invalid or malformed body_hash in receipt: {body_hash}")
        return False

    # Cross-verify order ID matching receipt order ID
    if order.get("id") != receipt.get("order_id"):
        logger.error("Order ID mismatch between order block and receipt block.")
        return False

    logger.info("JSON receipt and mandatory field validation passed successfully.")
    return True


def calculate_sha256(file_path: Path, chunk_size: int = 8192) -> str:
    """Computes and returns the SHA-256 checksum hex digest of a given file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def verify_file_checksum(src_path: Path, dest_path: Path) -> bool:
    """Verifies that the SHA-256 checksum of the destination file matches the source file."""
    logger.info("Starting SHA-256 checksum verification between source and destination...")
    
    src_checksum = calculate_sha256(src_path)
    dest_checksum = calculate_sha256(dest_path)
    
    logger.info(f"Source SHA-256      : {src_checksum}")
    logger.info(f"Destination SHA-256 : {dest_checksum}")
    
    if src_checksum != dest_checksum:
        logger.error("Checksum mismatch! The destination file does not match the source file.")
        return False
        
    logger.info("SHA-256 checksum verification passed successfully.")
    return True


def copy_and_validate(src_path: Path, dest_path: Path) -> None:
    """Reads, validates, copies PREDICTED.json to the output path, verifies checksums, and reports status summary."""
    try:
        if not src_path.is_file():
            raise FileNotFoundError(f"Source file does not exist or is not a valid file: {src_path}")

        logger.info(f"Reading source file from {src_path}")
        with open(src_path, "r", encoding="utf-8") as f:
            content = f.read()

        data = json.loads(content)
    except FileNotFoundError as fnf:
        logger.error(f"[ERROR] File Not Found: {fnf}")
        sys.exit(1)
    except json.JSONDecodeError as jde:
        logger.error(f"[ERROR] Malformed JSON in source file: {jde}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"[ERROR] Unexpected error reading source file: {e}")
        sys.exit(1)

    # Perform receipt validation
    if not validate_receipt_structure(data):
        logger.error("Validation failed. Aborting copy operation.")
        sys.exit(1)

    # Ensure destination directory exists
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    logger.info(f"Ensuring destination directory exists: {dest_path.parent}")

    # Perform binary copy to preserve exact byte content and checksum
    try:
        with open(src_path, "rb") as f_src, open(dest_path, "wb") as f_dest:
            f_dest.write(f_src.read())
        
        file_size_bytes = dest_path.stat().st_size
        logger.info(f"Successfully copied validated file to {dest_path} (Size: {file_size_bytes} bytes)")
    except Exception as e:
        logger.error(f"[ERROR] Failed to copy destination file: {e}")
        sys.exit(1)

    # Perform SHA-256 checksum verification
    checksum = calculate_sha256(src_path)
    if not verify_file_checksum(src_path, dest_path):
        logger.error("Checksum verification failed. Aborting process.")
        sys.exit(1)

    # Print structured status summary to stdout
    status_summary = {
        "status": "success",
        "source": str(src_path),
        "destination": str(dest_path),
        "output_size_bytes": file_size_bytes,
        "sha256_checksum": checksum,
        "handle": data.get("handle"),
        "order_id": data.get("order", {}).get("id"),
        "agent_id": data.get("receipt", {}).get("agent_id")
    }
    print(json.dumps(status_summary, indent=2))


def main() -> None:
    """Main execution entry point."""
    logger.info("Initializing PREDICTED.json copy and validation utility.")
    src, dest = resolve_paths()
    copy_and_validate(src, dest)
    logger.info("Process completed successfully.")


if __name__ == "__main__":
    main()
