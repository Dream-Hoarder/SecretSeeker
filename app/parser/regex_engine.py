import re

# Define comprehensive regex patterns for various token types.
# These patterns are designed to be broad for a prototype.
# For production, they would need significant refinement, negative lookaheads,
# and context-aware matching to reduce false positives.
TOKEN_PATTERNS = {
    # Generic API Keys/Tokens (often long alphanumeric strings)
    "API_KEY_GENERIC": r"[a-zA-Z0-9]{32,96}", # 32 to 96 chars, common for many API keys

    # Generic Passwords/Secrets (look for common keywords followed by a value)
    "PASSWORD_GENERIC": r"(?i)(password|passwd|pwd|secret|token|key|api_key|auth_token)\s*[:=]\s*['\"]?([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?`~]{8,128})['\"]?",

    # Cloud Credentials
    "AWS_ACCESS_KEY": r"AKIA[0-9A-Z]{16}",
    "AWS_SECRET_KEY": r"[0-9a-zA-Z\/+]{40}",
    "AZURE_SAS_TOKEN": r"sig=[a-zA-Z0-9%]{40,}|sv=[0-9]{4}-[0-9]{2}-[0-9]{2}&ss=[a-z]+&srt=[a-z]+&sp=[a-z]+&se=[0-9T:-]+Z&st=[0-9T:-]+Z&spr=[a-z]+&sig=[a-zA-Z0-9%]{40,}", # More robust SAS token
    "GCP_API_KEY": r"AIza[0-9A-Za-z\-_]{35}",
    "GCP_SERVICE_ACCOUNT_KEY_START": r"-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+\/=\n]{100,}\n-----END PRIVATE KEY-----", # Matches full PEM block

    # Version Control / Collaboration Tokens
    "GITHUB_TOKEN": r"ghp_[a-zA-Z0-9]{36}|[a-f0-9]{40}", # GitHub Personal Access Token (ghp_) or OAuth token (40 hex chars)
    "GITLAB_TOKEN": r"glpat-[a-zA-Z0-9\-_]{20}|glsa-[a-zA-Z0-9\-_]{20}", # GitLab Personal Access Token (glpat-) or Deploy Token (glsa-)
    "SLACK_BOT_TOKEN": r"xoxb-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24}",
    "DISCORD_BOT_TOKEN": r"[MN][A-Za-z0-9]{23}\.[A-Za-z0-9]{6}\.[A-Za-z0-9]{27}", # Discord bot token format

    # Payment Gateway Keys
    "STRIPE_API_KEY_LIVE": r"sk_live_[0-9a-zA-Z]{24}",
    "STRIPE_API_KEY_TEST": r"sk_test_[0-9a-zA-Z]{24}",
    "PAYPAL_CLIENT_SECRET": r"EC[0-9A-Z]{23}[a-zA-Z0-9]{16}", # Example, specific pattern varies

    # Cryptographic Keys/Certificates
    "PRIVATE_KEY_PEM_START": r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
    "PRIVATE_KEY_PKCS8_START": r"-----BEGIN PRIVATE KEY-----",
    "SSH_PRIVATE_KEY_START": r"-----BEGIN OPENSSH PRIVATE KEY-----",
    "PGP_PRIVATE_KEY_START": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",

    # Web Tokens
    "BEARER_TOKEN": r"Bearer\s[a-zA-Z0-9\-_=\.]{20,}", # Generic Bearer token
    "JWT_TOKEN": r"eyJ[a-zA-Z0-9-_]+\.eyJ[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+", # Basic JWT structure (header.payload.signature)

    # Cryptocurrency Specific (Ethereum, Mnemonics)
    "ETHEREUM_ADDRESS": r"0x[a-fA-F0-9]{40}", # Standard 40 hex chars prefixed with 0x
    "MNEMONIC_PHRASE": r"\b(?:[a-z]+ ){11}[a-z]+\b|\b(?:[a-z]+ ){23}[a-z]+\b", # 12 or 24 word mnemonic (space separated)
    "BITCOIN_PRIVATE_KEY_WIF": r"5[HJK][1-9A-Za-z]{48,49}|K[1-9A-Za-z]{50,51}|L[1-9A-Za-z]{50,51}", # Wallet Import Format (WIF)
    "SOLANA_PRIVATE_KEY": r"[1-9A-Za-z]{87,88}", # Solana private key (base58 encoded)
    "TRON_PRIVATE_KEY": r"5[0-9a-fA-F]{63}", # Tron private key (hex)
}

def scan_content(content: str, source_name: str = "unknown"):
    """
    Scans the given content string for all defined token patterns.

    Args:
        content (str): The string content to scan.
        source_name (str): A descriptive name for the source of the content (e.g., file path).

    Returns:
        list: A list of dictionaries, where each dictionary represents a found token.
              Each dictionary contains:
              - 'source': The name of the content source.
              - 'tokenType': The type of token found (e.g., 'ETHEREUM_ADDRESS').
              - 'match': The exact string that matched the pattern.
              - 'line': The line number where the match was found (1-indexed).
              - 'startChar': The starting character index of the match within its line.
              - 'endChar': The ending character index of the match within its line.
    """
    found_tokens = []
    lines = content.splitlines(keepends=True) # Keepends to correctly calculate line positions

    for token_type, pattern_str in TOKEN_PATTERNS.items():
        # Compile regex pattern for efficiency, ensure it's global for multiple matches
        pattern = re.compile(pattern_str)

        # Iterate over all matches in the content
        for match in pattern.finditer(content):
            matched_string = match.group(0)

            # --- Heuristic to reduce false positives for generic patterns ---
            # Skip very long generic matches that might be random data
            if "GENERIC" in token_type and len(matched_string) > 128:
                continue
            # Skip generic password matches that are too short to be meaningful
            if token_type == "PASSWORD_GENERIC" and len(match.groups()[-1]) < 8: # Check the captured password part
                continue

            # Calculate line number and character position within the line
            line_num = 1
            char_in_line_start = match.start()
            for i, line_content in enumerate(lines):
                if char_in_line_start < len(line_content):
                    break
                char_in_line_start -= len(line_content)
                line_num += 1

            found_tokens.append({
                "source": source_name,
                "tokenType": token_type,
                "match": matched_string,
                "line": line_num,
                "startChar": char_in_line_start,
                "endChar": char_in_line_start + len(matched_string)
            })
    return found_tokens