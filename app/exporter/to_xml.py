import json
import os
from typing import List, Dict, Any
from xml.etree.ElementTree import Element, SubElement, tostring
from xml.dom import minidom # For pretty printing XML

def generate_xml_report(scan_results: List[Dict[str, Any]], output_filepath: str) -> None:
    """
    Generates an XML report from the scan results.

    Args:
        scan_results (List[Dict[str, Any]]): A list of dictionaries, where each
                                             dictionary represents a found token.
        output_filepath (str): The full path where the XML report should be saved.
    """
    root = Element("SecretSeekerScanReport")

    # Add metadata
    metadata = SubElement(root, "Metadata")
    SubElement(metadata, "ScanDate").text = os.path.basename(output_filepath).split('_')[1].split('.')[0] if '_' in os.path.basename(output_filepath) else 'N/A'
    SubElement(metadata, "TotalTokensFound").text = str(len(scan_results))

    tokens_element = SubElement(root, "FoundTokens")

    if not scan_results:
        no_results = SubElement(tokens_element, "NoResults")
        no_results.text = "No potential tokens were found during this scan."
    else:
        for i, token in enumerate(scan_results):
            token_element = SubElement(tokens_element, "Token", id=str(i + 1))
            SubElement(token_element, "TokenType").text = token.get('tokenType', 'N/A')
            SubElement(token_element, "FilePath").text = token.get('source', 'N/A')
            SubElement(token_element, "Line").text = str(token.get('line', 'N/A'))
            SubElement(token_element, "Match").text = token.get('match', 'N/A')
            SubElement(token_element, "StartChar").text = str(token.get('startChar', 'N/A'))
            SubElement(token_element, "EndChar").text = str(token.get('endChar', 'N/A'))

    # Pretty print the XML
    rough_string = tostring(root, 'utf-8')
    reparsed = minidom.parseString(rough_string)
    pretty_xml_as_string = reparsed.toprettyxml(indent="    ", encoding="utf-8").decode('utf-8')

    try:
        # Ensure the directory exists before writing the file
        output_dir = os.path.dirname(output_filepath)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)

        with open(output_filepath, 'w', encoding='utf-8') as f:
            f.write(pretty_xml_as_string)
        print(f"XML report saved to: {output_filepath}")
    except Exception as e:
        print(f"Error saving XML report to {output_filepath}: {e}", file=sys.stderr)
        raise # Re-raise to be caught by the calling GUI/scanner

# Example usage (for testing this module directly)
if __name__ == "__main__":
    # Dummy scan results for testing
    dummy_results = [
        {
            "source": "C:\\test_data\\config.txt",
            "tokenType": "API_KEY_GENERIC",
            "match": "abcdef1234567890abcdef1234567890",
            "line": 10,
            "startChar": 5,
            "endChar": 37
        },
        {
            "source": "C:\\Users\\user\\wallet.ldb",
            "tokenType": "ETHEREUM_ADDRESS",
            "match": "0x742d35Cc6634C0532925a3b844Bc454e4438f444",
            "line": 1,
            "startChar": 123,
            "endChar": 165
        }
    ]

    # Test with results
    print("--- Generating XML report with results ---")
    generate_xml_report(dummy_results, os.path.join(os.getcwd(), "output", "secretseeker_report_with_results.xml"))

    # Test with no results
    print("\n--- Generating XML report with no results ---")
    generate_xml_report([], os.path.join(os.getcwd(), "output", "secretseeker_report_no_results.xml"))

