import sys
import os
import subprocess
import json
from datetime import datetime # Import datetime for timestamping output files
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLineEdit, QPushButton, QCheckBox, QTextEdit, QLabel, QFileDialog,
    QComboBox, QSizePolicy, QMessageBox
)
from PyQt5.QtCore import Qt, QProcess, pyqtSignal

# Import exporter modules
from app.exporter import to_html
from app.exporter import to_xml

# Define the project root relative to this script
# Assumes main_gui.py is in gui/ and project root is one level up from gui/
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SCANNER_SCRIPT_PATH = os.path.join(PROJECT_ROOT, 'app', 'scanner.py')
CONFIG_DIR_PATH = os.path.join(PROJECT_ROOT, 'config')
OUTPUT_DIR_PATH = os.path.join(PROJECT_ROOT, 'output')
STYLE_SHEET_PATH = os.path.join(PROJECT_ROOT, 'gui', 'assets', 'style.css')

class SecretSeekerGUI(QMainWindow):
    # Custom signal to update UI from QProcess output
    scan_output_ready = pyqtSignal(str)
    scan_error_ready = pyqtSignal(str)
    scan_finished = pyqtSignal(int, QProcess.ExitStatus, str) # Added scan_path to signal

    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecretSeeker - Hybrid Token Finder")
        self.setGeometry(100, 100, 1000, 700) # Increased default window size

        self.process = None # To hold the QProcess instance
        self.current_scan_results = [] # To store JSON results for export
        self.current_scan_results_raw_output = "" # To accumulate raw output for JSON parsing

        self._apply_stylesheet()
        self._init_ui()
        self._ensure_output_directory()

    def _apply_stylesheet(self):
        """Loads and applies the CSS stylesheet."""
        if os.path.exists(STYLE_SHEET_PATH):
            with open(STYLE_SHEET_PATH, "r") as f:
                self.setStyleSheet(f.read())
        else:
            print(f"Warning: Stylesheet not found at {STYLE_SHEET_PATH}. Using default styles.", file=sys.stderr)

    def _init_ui(self):
        """Initializes the user interface components."""
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # --- Input Section ---
        input_group_layout = QVBoxLayout()
        input_group_layout.setSpacing(10) # Spacing between elements

        # Path selection
        path_layout = QHBoxLayout()
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Enter path to scan (file or directory)")
        self.path_input.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.browse_button = QPushButton("Browse...")
        self.browse_button.clicked.connect(self._browse_path)
        path_layout.addWidget(self.path_input)
        path_layout.addWidget(self.browse_button)
        input_group_layout.addLayout(path_layout)

        # Options
        options_layout = QHBoxLayout()
        self.recursive_checkbox = QCheckBox("Scan Recursively")
        self.recursive_checkbox.setChecked(True) # Default to recursive
        options_layout.addWidget(self.recursive_checkbox)

        # Output format selector
        output_format_label = QLabel("Report Format:")
        self.output_format_combo = QComboBox()
        self.output_format_combo.addItems(["JSON (Display)", "JSON (File)", "HTML (File)", "XML (File)"])
        self.output_format_combo.setToolTip("JSON (Display) shows results in the app. Other formats save to file.")
        options_layout.addWidget(output_format_label)
        options_layout.addWidget(self.output_format_combo)
        options_layout.addStretch(1) # Pushes elements to the left
        input_group_layout.addLayout(options_layout)

        # Scan button
        self.scan_button = QPushButton("Start Scan")
        self.scan_button.clicked.connect(self._start_scan)
        self.scan_button.setMinimumHeight(40) # Make button a bit taller
        input_group_layout.addWidget(self.scan_button)

        main_layout.addLayout(input_group_layout)

        # --- Status/Message Area ---
        self.status_label = QLabel("Ready to scan.")
        self.status_label.setObjectName("statusLabel") # For CSS styling
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setWordWrap(True)
        main_layout.addWidget(self.status_label)

        # --- Results Section ---
        results_group_layout = QVBoxLayout()
        results_label = QLabel("Scan Results:")
        results_group_layout.addWidget(results_label)

        self.results_output = QTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText("Scan results will appear here...")
        self.results_output.setFontFamily("Consolas") # Monospace font for code/JSON
        self.results_output.setFontPointSize(10)
        results_group_layout.addWidget(self.results_output)

        main_layout.addLayout(results_group_layout)

        # Set stretch factors for sections
        main_layout.setStretchFactor(input_group_layout, 0)
        main_layout.setStretchFactor(self.status_label, 0)
        main_layout.setStretchFactor(results_group_layout, 1) # Results area takes most space

    def _ensure_output_directory(self):
        """Ensures the output directory exists for reports and logs."""
        if not os.path.exists(OUTPUT_DIR_PATH):
            try:
                os.makedirs(OUTPUT_DIR_PATH)
                print(f"Created output directory: {OUTPUT_DIR_PATH}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Could not create output directory: {OUTPUT_DIR_PATH}\nError: {e}")
                self.status_label.setText(f"Error: Could not create output directory. Check permissions.")

    def _browse_path(self):
        """Opens a file/directory dialog to select the scan path."""
        dialog = QFileDialog(self)
        # Allow selecting either a file or a directory
        dialog.setFileMode(QFileDialog.DirectoryOnly if self.recursive_checkbox.isChecked() else QFileDialog.AnyFile)
        dialog.setOption(QFileDialog.DontUseNativeDialog, False) # Use native dialog if preferred

        # Set initial directory to user's home or desktop
        initial_dir = os.path.expanduser("~")
        if os.path.exists(os.path.join(initial_dir, "Desktop")):
            initial_dir = os.path.join(initial_dir, "Desktop")
        dialog.setDirectory(initial_dir)

        if dialog.exec_():
            selected_path = dialog.selectedFiles()[0]
            self.path_input.setText(selected_path)

    def _start_scan(self):
        """Initiates the scanning process by running the Python scanner script."""
        scan_path = self.path_input.text().strip()
        if not scan_path:
            self.status_label.setText("Error: Please enter a path to scan.")
            QMessageBox.warning(self, "Input Error", "Please enter a path to scan.")
            return

        if not os.path.exists(scan_path):
            self.status_label.setText(f"Error: Path does not exist: {scan_path}")
            QMessageBox.warning(self, "Input Error", f"The specified path does not exist:\n{scan_path}")
            return

        self.results_output.clear()
        self.status_label.setText("Scanning in progress...")
        self.scan_button.setEnabled(False)
        self.browse_button.setEnabled(False)
        self.path_input.setEnabled(False)
        self.recursive_checkbox.setEnabled(False)
        self.output_format_combo.setEnabled(False)

        # Prepare arguments for the scanner.py script
        args = [
            sys.executable, # Use the same python executable that runs the GUI
            SCANNER_SCRIPT_PATH,
            "-p", scan_path,
            "-c", CONFIG_DIR_PATH
        ]

        if self.recursive_checkbox.isChecked() and os.path.isdir(scan_path):
            args.append("-r")

        # For GUI, we always want the scanner.py to output JSON to stdout
        # so we can capture and display/process it.
        # The exporter modules will handle saving to file if needed.
        # No -o argument for scanner.py here.

        # Initialize QProcess
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self._handle_stdout)
        self.process.readyReadStandardError.connect(self._handle_stderr)
        # Pass scan_path to finished signal so it can be used for report naming
        self.process.finished.connect(lambda exit_code, exit_status: self._scan_finished(exit_code, exit_status, scan_path))

        print(f"Executing command: {' '.join(args)}") # For debugging
        self.process.start(args[0], args[1:]) # Start the process

    def _handle_stdout(self):
        """Reads standard output from the scanning process."""
        data = self.process.readAllStandardOutput().data().decode('utf-8', errors='ignore')
        # Accumulate output to parse as JSON later
        self.current_scan_results_raw_output += data
        # Only append non-JSON block messages to results_output during scan
        # The actual JSON will be parsed and displayed after scan_finished
        if "--- Scan Results ---" not in data and "--- End Scan Results ---" not in data:
            self.scan_output_ready.emit(data.strip()) # Emit signal to update UI in main thread

    def _handle_stderr(self):
        """Reads standard error from the scanning process."""
        data = self.process.readAllStandardError().data().decode('utf-8', errors='ignore')
        self.scan_error_ready.emit(data) # Emit signal to update UI in main thread

    def _scan_finished(self, exit_code, exit_status, scan_path):
        """Handles the completion of the scanning process."""
        # Process the accumulated JSON output
        try:
            # The scanner.py prints other messages before and after the JSON.
            # We need to extract the actual JSON block.
            json_start_tag = "--- Scan Results ---"
            json_end_tag = "--- End Scan Results ---"

            json_start_index = self.current_scan_results_raw_output.find(json_start_tag)
            json_end_index = self.current_scan_results_raw_output.find(json_end_tag)

            if json_start_index != -1 and json_end_index != -1:
                json_string = self.current_scan_results_raw_output[json_start_index + len(json_start_tag):json_end_index].strip()
                self.current_scan_results = json.loads(json_string)
            else:
                self.current_scan_results = [] # No JSON block found
                self.results_output.append("<span style='color: orange;'>Warning: Could not parse JSON results from scanner output.</span>")
                print("Warning: Could not parse JSON results from scanner output.")

        except json.JSONDecodeError as e:
            self.current_scan_results = []
            self.results_output.append(f"<span style='color: red;'>Error parsing JSON results: {e}</span>")
            print(f"Error parsing JSON results: {e}")
        finally:
            self.scan_finished.emit(exit_code, exit_status, scan_path) # Emit signal to update UI in main thread

    # Slots connected to custom signals (ensures UI updates are thread-safe)
    def _update_output_text(self, text):
        self.results_output.append(text)

    def _update_error_text(self, text):
        # Display errors in the results pane, possibly in a different color
        self.results_output.append(f"<span style='color: red;'>ERROR: {text.strip()}</span>")
        self.status_label.setText("Scan completed with errors. Check results pane.")

    def _finalize_scan_ui(self, exit_code, exit_status, scan_path):
        """Resets UI elements and handles report generation after scan completion."""
        self.scan_button.setEnabled(True)
        self.browse_button.setEnabled(True)
        self.path_input.setEnabled(True)
        self.recursive_checkbox.setEnabled(True)
        self.output_format_combo.setEnabled(True)

        # Clear previous raw output
        self.current_scan_results_raw_output = ""

        if exit_status == QProcess.NormalExit and exit_code == 0:
            self.status_label.setText("Scan completed successfully!")
            self._handle_report_generation(scan_path)
        else:
            self.status_label.setText(f"Scan finished with errors (Exit Code: {exit_code}). See output for details.")
            QMessageBox.warning(self, "Scan Finished", f"Scan completed with exit code {exit_code}. Check results for details.")
            # Still attempt to handle report generation even with errors if JSON was parsed
            self._handle_report_generation(scan_path)

        # Disconnect signals to prevent multiple connections on subsequent scans
        # Ensure the lambda connection is disconnected properly
        try:
            self.process.readyReadStandardOutput.disconnect(self._handle_stdout)
            self.process.readyReadStandardError.disconnect(self._handle_stderr)
            # Disconnect the lambda by finding its connection
            self.process.finished.disconnect(lambda exit_code, exit_status: self._scan_finished(exit_code, exit_status, scan_path))
        except TypeError: # Handle cases where disconnect might fail if not connected
            pass
        self.process = None # Clear the process instance

    def _handle_report_generation(self, scan_path):
        """Generates the report based on the selected format."""
        selected_format = self.output_format_combo.currentText()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        # Sanitize scan_path for filename: replace non-alphanumeric with underscore
        base_filename_raw = os.path.basename(scan_path)
        base_filename = "".join(c if c.isalnum() else "_" for c in base_filename_raw)
        if os.path.isdir(scan_path):
            base_filename = "directory_scan" if not base_filename else f"dir_{base_filename}"
        elif not base_filename: # Fallback if base_filename is empty for a file
            base_filename = "file_scan"

        report_filename_base = f"secretseeker_report_{base_filename}_{timestamp}"

        try:
            if selected_format == "JSON (Display)":
                self.results_output.clear() # Clear any previous non-JSON output
                self.results_output.setText(json.dumps(self.current_scan_results, indent=4))
                self.status_label.setText(f"Scan completed. Found {len(self.current_scan_results)} tokens.")
            elif selected_format == "JSON (File)":
                output_file = os.path.join(OUTPUT_DIR_PATH, f"{report_filename_base}.json")
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(self.current_scan_results, f, indent=4)
                self.status_label.setText(f"Scan completed. JSON report saved to: {output_file}")
                QMessageBox.information(self, "Report Saved", f"JSON report saved to:\n{output_file}")
            elif selected_format == "HTML (File)":
                output_file = os.path.join(OUTPUT_DIR_PATH, f"{report_filename_base}.html")
                to_html.generate_html_report(self.current_scan_results, output_file)
                self.status_label.setText(f"Scan completed. HTML report saved to: {output_file}")
                QMessageBox.information(self, "Report Saved", f"HTML report saved to:\n{output_file}")
            elif selected_format == "XML (File)":
                output_file = os.path.join(OUTPUT_DIR_PATH, f"{report_filename_base}.xml")
                to_xml.generate_xml_report(self.current_scan_results, output_file)
                self.status_label.setText(f"Scan completed. XML report saved to: {output_file}")
                QMessageBox.information(self, "Report Saved", f"XML report saved to:\n{output_file}")
        except Exception as e:
            self.status_label.setText(f"Error generating report: {e}")
            QMessageBox.critical(self, "Report Error", f"Failed to generate report:\n{e}")
            print(f"Error generating report: {e}", file=sys.stderr)


# --- Main Application Entry Point ---
if __name__ == "__main__":
    # Ensure the current working directory is the project root for relative paths to work
    os.chdir(PROJECT_ROOT)

    app = QApplication(sys.argv)

    # Connect custom signals to slots
    gui = SecretSeekerGUI()
    gui.scan_output_ready.connect(gui._update_output_text)
    gui.scan_error_ready.connect(gui._update_error_text)
    gui.scan_finished.connect(gui._finalize_scan_ui) # This signal now triggers the final UI update and report generation

    gui.show()
    sys.exit(app.exec_())

