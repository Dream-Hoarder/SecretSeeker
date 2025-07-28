import os

def extract_strings_from_binary(filepath: str, min_length: int = 8, max_length: int = 2048) -> str:
    """
    Attempts to extract printable ASCII/UTF-8 strings from a binary file.
    This is a simplified approach for LevelDB-like files for prototyping,
    as proper LevelDB parsing requires a dedicated library (e.g., plyvel).

    Args:
        filepath (str): The path to the binary file (e.g., LevelDB .ldb or .log file).
        min_length (int): Minimum length of a string to be extracted.
        max_length (int): Maximum length of a string to be extracted.

    Returns:
        str: A concatenated string of all extracted printable strings, separated by newlines.
    """
    extracted_content = []
    try:
        with open(filepath, 'rb') as f:
            binary_data = f.read()

        current_string_bytes = bytearray()
        for byte in binary_data:
            # Check if byte is a printable ASCII character (32-126) or common whitespace (9-13)
            if (32 <= byte <= 126) or (byte in [9, 10, 13]): # Tab, Newline, Carriage Return
                current_string_bytes.append(byte)
            else:
                # Non-printable character found, end of current string
                if len(current_string_bytes) >= min_length:
                    try:
                        # Attempt to decode as UTF-8, fall back to latin-1 if needed
                        decoded_string = current_string_bytes.decode('utf-8', errors='ignore')
                        extracted_content.append(decoded_string)
                    except UnicodeDecodeError:
                        # Fallback for characters not valid in UTF-8
                        decoded_string = current_string_bytes.decode('latin-1', errors='ignore')
                        extracted_content.append(decoded_string)
                current_string_bytes = bytearray() # Reset for next string

        # After loop, check if there's a pending string
        if len(current_string_bytes) >= min_length:
            try:
                decoded_string = current_string_bytes.decode('utf-8', errors='ignore')
                extracted_content.append(decoded_string)
            except UnicodeDecodeError:
                decoded_string = current_string_bytes.decode('latin-1', errors='ignore')
                extracted_content.append(decoded_string)

    except Exception as e:
        print(f"Error processing binary file {filepath}: {e}")
        return ""

    # Join extracted strings, limiting total length to avoid memory issues with huge files
    return "\n".join(extracted_content)[:max_length]

