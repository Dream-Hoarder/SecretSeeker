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