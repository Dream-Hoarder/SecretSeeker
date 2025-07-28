import os
import re
import json
import argparse

# --- Configuration ---
# Define common regex patterns for various token types.
# IMPORTANT: These are illustrative. For real-world use, expand and refine these patterns.
TOKEN_PATTERNS = {
    "API_KEY_GENERIC": r"[a-zA-Z0-9]{32,64}",  # Generic long alphanumeric string
    "PASSWORD_GENERIC": r"(?i)(password|passwd|pwd|secret|token|key)\s*[:=]\s*['\"]?([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?`~]{8,})['\"]?", # Generic password/secret
    "AWS_ACCESS_KEY": r"AKIA[0-9A-Z]{16}",
    "AWS_SECRET_KEY": r"[0-9a-zA-Z\/+]{40}",
    "AZURE_SAS_TOKEN": r"sig=[a-zA-Z0-9%]{40,}", # Simplified SAS token
    "GITHUB_TOKEN": r"ghp_[a-zA-Z0-9]{36}",
    "BEARER_TOKEN": r"Bearer\s[a-zA-Z0-9\-_=\.]{20,}", # Generic Bearer token
    "PRIVATE_KEY_START": r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
    "GOOGLE_API_KEY": r"AIza[0-9A-Za-z\-_]{35}",
    "STRIPE_API_KEY": r"sk_live_[0-9a-zA-Z]{24}", # Live Stripe key
    "SLACK_BOT_TOKEN": r"xoxb-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24}",
    "JWT_TOKEN": r"eyJ[a-zA-Z0-9-_]+\.eyJ[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+", # Basic JWT structure
}

# File extensions to scan. Add or remove as needed.
SCAN_FILE_EXTENSIONS = [
    ".txt", ".log", ".json", ".xml", ".config", ".yml", ".yaml", ".env",
    ".ini", ".properties", ".sh", ".ps1", ".bat", ".cmd", ".js", ".py",
    ".java", ".cs", ".php", ".go", ".rb", ".c", ".cpp", ".h", ".hpp",
    ".html", ".htm", ".css", ".md", ".sql"
]

# Max file size to read in bytes (e.g., 5MB) to prevent reading huge binary files
MAX_FILE_SIZE = 5 * 1024 * 1024

# --- Helper Functions ---
def is_text_file(filepath):
    """
    Attempts to determine if a file is a text file by checking its extension
    and a small portion of its content.
    """
    _, ext = os.path.splitext(filepath)
    if ext.lower() not in SCAN_FILE_EXTENSIONS:
        return False
    
    # Basic check for null bytes which often indicate a binary file
    try:
        with open(filepath, 'rb') as f:
            # Read first 1024 bytes
            chunk = f.read(1024)
            if b'\0' in chunk:
                return False
        return True
    except Exception:
        return False

def scan_file(filepath):
    """
    Scans a single file for defined token patterns.
    Returns a list of dictionaries, each representing a found token.
    """
    found_tokens = []
    if not os.path.exists(filepath) or not os.path.isfile(filepath):
        return found_tokens

    file_size = os.path.getsize(filepath)
    if file_size == 0 or file_size > MAX_FILE_SIZE:
        # Skip empty or overly large files
        return found_tokens

    if not is_text_file(filepath):
        # Skip non-text files based on extension and content check
        return found_tokens

    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        for token_type, pattern in TOKEN_PATTERNS.items():
            for match in re.finditer(pattern, content):
                # Avoid capturing overly long generic matches unless they are specific
                if "GENERIC" in token_type and len(match.group(0)) > 128:
                    continue # Skip very long generic matches to reduce false positives

                found_tokens.append({
                    "filePath": filepath,
                    "tokenType": token_type,
                    "match": match.group(0),
                    "line": content.count('\n', 0, match.start()) + 1,
                    "startChar": match.start(),
                    "endChar": match.end()
                })
    except Exception as e:
        # Log error for file access issues, but don't stop the scan
        print(f"Error reading or scanning file {filepath}: {e}", file=os.stderr)
    return found_tokens

def scan_directory(directory_path, recursive=False):
    """
    Scans a directory (and optionally its subdirectories) for tokens.
    Returns a list of all found tokens.
    """
    all_found_tokens = []
    if not os.path.exists(directory_path) or not os.path.isdir(directory_path):
        print(f"Error: Directory not found or is not a directory: {directory_path}", file=os.stderr)
        return all_found_tokens

    for root, _, files in os.walk(directory_path):
        for file in files:
            filepath = os.path.join(root, file)
            all_found_tokens.extend(scan_file(filepath))
        if not recursive:
            break # Only scan top-level if not recursive
    return all_found_tokens

# --- Main Execution ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Hybrid Token Finder - Python Scanning Engine."
    )
    parser.add_argument(
        "-p", "--path",
        required=True,
        help="Path to the file or directory to scan."
    )
    parser.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="Scan directories recursively (only applies if path is a directory)."
    )
    parser.add_argument(
        "-o", "--output",
        default="json",
        choices=["json", "xml"],
        help="Output format (json or xml). Default is json."
    )
    parser.add_argument(
        "-f", "--output-file",
        help="Optional: Path to save the output report. If not specified, output is printed to stdout."
    )

    args = parser.parse_args()

    results = []
    if os.path.isfile(args.path):
        print(f"Scanning single file: {args.path}")
        results = scan_file(args.path)
    elif os.path.isdir(args.path):
        print(f"Scanning directory: {args.path} (Recursive: {args.recursive})")
        results = scan_directory(args.path, args.recursive)
    else:
        print(f"Error: Invalid path provided: {args.path}. Must be a file or directory.", file=os.stderr)
        exit(1)

    output_content = ""
    if args.output == "json":
        output_content = json.dumps(results, indent=4)
    elif args.output == "xml":
        # Basic XML generation - for more complex XML, consider using ElementTree
        xml_header = '<?xml version="1.0" encoding="UTF-8"?>\n<TokenScanResults>\n'
        xml_footer = '</TokenScanResults>'
        xml_entries = []
        for token in results:
            xml_entries.append(f"  <Token>\n"
                               f"    <FilePath>{token['filePath']}</FilePath>\n"
                               f"    <TokenType>{token['tokenType']}</TokenType>\n"
                               f"    <Match>{token['match']}</Match>\n"
                               f"    <Line>{token['line']}</Line>\n"
                               f"    <StartChar>{token['startChar']}</StartChar>\n"
                               f"    <EndChar>{token['endChar']}</EndChar>\n"
                               f"  </Token>")
        output_content = xml_header + "\n".join(xml_entries) + "\n" + xml_footer

    if args.output_file:
        try:
            with open(args.output_file, 'w', encoding='utf-8') as f:
                f.write(output_content)
            print(f"Scan results saved to: {args.output_file}")
        except Exception as e:
            print(f"Error saving output to file {args.output_file}: {e}", file=os.stderr)
    else:
        print("\n--- Scan Results ---")
        print(output_content)
        print("--- End Scan Results ---")






        import os
import json
import argparse
from typing import List, Dict, Any

# Import our custom modules
from app.parser import regex_engine
from app.parser import leveldb_parser

# --- Configuration Loading ---
def load_config(config_dir: str) -> Dict[str, List[str]]:
    """
    Loads configuration lists from the specified directory.
    """
    config = {
        "extensions_list": [],
        "folders_to_scan": [], # Not directly used by this scanner, but good to have for future
        "keywords": [] # Not directly used by regex engine, but good for future keyword scanning
    }

    try:
        # Load extensions_list.txt
        extensions_path = os.path.join(config_dir, "extensions_list.txt")
        if os.path.exists(extensions_path):
            with open(extensions_path, 'r', encoding='utf-8') as f:
                config["extensions_list"] = [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]
        else:
            print(f"Warning: extensions_list.txt not found at {extensions_path}. Using default extensions.", file=os.stderr)
            # Default extensions if config file is missing
            config["extensions_list"] = [
                ".txt", ".log", ".json", ".xml", ".config", ".yml", ".yaml", ".env",
                ".ini", ".properties", ".sh", ".ps1", ".bat", ".cmd", ".js", ".py",
                ".java", ".cs", ".php", ".go", ".rb", ".c", ".cpp", ".h", ".hpp",
                ".html", ".htm", ".css", ".md", ".sql", ".ldb", ".log", ".sqlite"
            ]

        # Load keywords.txt (for future use or if a keyword-based scanner is added)
        keywords_path = os.path.join(config_dir, "keywords.txt")
        if os.path.exists(keywords_path):
            with open(keywords_path, 'r', encoding='utf-8') as f:
                config["keywords"] = [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]

    except Exception as e:
        print(f"Error loading configuration from {config_dir}: {e}", file=os.stderr)
    return config

# --- File Scanning Logic ---
def is_text_file(filepath: str, allowed_extensions: List[str]) -> bool:
    """
    Checks if a file is likely a text file based on extension and initial content.
    """
    _, ext = os.path.splitext(filepath)
    if ext.lower() not in allowed_extensions:
        return False

    # Basic check for null bytes which often indicate a binary file
    try:
        with open(filepath, 'rb') as f:
            chunk = f.read(1024) # Read first 1KB
            if b'\0' in chunk and ext.lower() not in ['.ldb', '.log', '.sqlite']:
                # If it's a known binary-like extension, allow null bytes.
                # Otherwise, null bytes suggest it's not a plain text file.
                return False
        return True
    except Exception:
        return False

def scan_file(filepath: str, config: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """
    Scans a single file for tokens based on its type.
    """
    found_tokens = []
    file_size = os.path.getsize(filepath)

    # Skip empty or overly large files (e.g., > 50MB to prevent memory issues)
    if file_size == 0 or file_size > (50 * 1024 * 1024):
        return found_tokens

    _, ext = os.path.splitext(filepath)
    ext = ext.lower()

    file_content = ""
    if ext in ['.ldb', '.log', '.sqlite']: # Treat these as potentially binary/LevelDB-like
        # For LevelDB, IndexedDB, and SQLite, attempt to extract strings
        # NOTE: This is a simplified approach. Proper parsing requires specific libraries.
        file_content = leveldb_parser.extract_strings_from_binary(filepath)
        if not file_content: # If no strings extracted, skip
            return found_tokens
    elif is_text_file(filepath, config["extensions_list"]):
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                file_content = f.read()
        except Exception as e:
            print(f"Error reading text file {filepath}: {e}", file=os.stderr)
            return found_tokens
    else:
        # Skip files that are not recognized text or binary-like for string extraction
        return found_tokens

    if file_content:
        found_tokens.extend(regex_engine.scan_content(file_content, filepath))

    return found_tokens

def scan_path(target_path: str, recursive: bool, config: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """
    Scans a given path (file or directory) for tokens.
    """
    all_found_tokens = []

    if not os.path.exists(target_path):
        print(f"Error: Path not found: {target_path}", file=os.stderr)
        return all_found_tokens

    if os.path.isfile(target_path):
        print(f"Scanning file: {target_path}")
        all_found_tokens.extend(scan_file(target_path, config))
    elif os.path.isdir(target_path):
        print(f"Scanning directory: {target_path} (Recursive: {recursive})")
        for root, _, files in os.walk(target_path):
            for file_name in files:
                filepath = os.path.join(root, file_name)
                all_found_tokens.extend(scan_file(filepath, config))
            if not recursive:
                break # Only scan top-level if not recursive
    else:
        print(f"Error: Invalid path type for {target_path}. Must be a file or directory.", file=os.stderr)

    return all_found_tokens

# --- Main Execution ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Hybrid Token Finder - Python Scanning Engine."
    )
    parser.add_argument(
        "-p", "--path",
        required=True,
        help="Path to the file or directory to scan."
    )
    parser.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="Scan directories recursively (only applies if path is a directory)."
    )
    parser.add_argument(
        "-c", "--config-dir",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config"),
        help="Path to the configuration directory (containing extensions_list.txt, etc.)."
    )
    parser.add_argument(
        "-o", "--output-file",
        help="Optional: Path to save the output JSON report. If not specified, output is printed to stdout."
    )

    args = parser.parse_args()

    # Load configuration
    print(f"Loading configuration from: {args.config_dir}")
    app_config = load_config(args.config_dir)
    print(f"Loaded {len(app_config['extensions_list'])} extensions.")

    # Perform scan
    scan_results = scan_path(args.path, args.recursive, app_config)

    # Output results
    json_output = json.dumps(scan_results, indent=4)

    if args.output_file:
        try:
            # Ensure output directory exists
            output_dir = os.path.dirname(args.output_file)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir)
            with open(args.output_file, 'w', encoding='utf-8') as f:
                f.write(json_output)
            print(f"\nScan results saved to: {args.output_file}")
        except Exception as e:
            print(f"Error saving output to file {args.output_file}: {e}", file=os.stderr)
            print("\n--- Scan Results (printed to console due to file save error) ---")
            print(json_output)
            print("--- End Scan Results ---")
    else:
        print("\n--- Scan Results ---")
        print(json_output)
        print("--- End Scan Results ---")

