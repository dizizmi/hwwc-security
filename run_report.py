"""
Run full security analysis and save report to file.
Usage: python3 run_report.py
"""

from parser import parse_log_file
from anomaly_detector import (
    detect_repeated_errors,
    detect_error_bursts,
    detect_user_error_patterns,
    print_report,
    save_report
)

if __name__ == '__main__':
    print("Loading log file...")
    entries = parse_log_file('logs/sample.log')
    print(f"Loaded {len(entries)} log entries.")

    print("Running anomaly detection...")
    repeated      = detect_repeated_errors(entries)
    bursts        = detect_error_bursts(entries)
    user_patterns = detect_user_error_patterns(entries)

    # Print to terminal
    print_report(repeated, bursts, user_patterns)

    # Save to file
    save_report(repeated, bursts, user_patterns)
