"""
Log Parser for HWWC Event Ticketing System
Parses Laravel log files and extracts structured security-relevant events
"""

import re
import json
from pathlib import Path

# Laravel log line pattern
LOG_PATTERN = re.compile(
    r'\[(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]'
    r'\s(?P<environment>\w+)\.'
    r'(?P<level>\w+):'
    r'\s(?P<message>.+)'
)


def extract_context(message: str) -> tuple[str, dict]:
    """
    Split a log message into the text part and JSON context part.
    
    Example input:
        'Class not found {"userId":1,"exception":"..."}'
    
    Returns:
        ('Class not found', {'userId': 1, 'exception': '...'})
    """
    # Find where JSON context starts
    # Laravel always puts context as {"key": "value"} at the end
    json_start = message.find('{"')

    if json_start == -1:
        # No JSON context found - return message as-is
        return message.strip(), {}

    # Split into message text and JSON string
    text = message[:json_start].strip()
    json_str = message[json_start:]

    # Try to parse the JSON
    try:
        context = json.loads(json_str)
    except json.JSONDecodeError:
        # JSON is malformed - store raw
        context = {}

    return text, context


def parse_log_file(filepath: str) -> list[dict]:
    """Parse log file and return list of structured entries."""
    log_path = Path(filepath)

    if not log_path.exists():
        print(f"Error: Log file not found at {filepath}")
        return []

    entries = []

    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            match = LOG_PATTERN.match(line)
            if match:
                # Split message into text and JSON context
                text, context = extract_context(match.group('message'))

                entries.append({
                    'timestamp': match.group('timestamp'),
                    'environment': match.group('environment'),
                    'level': match.group('level').upper(),
                    'message': text,
                    'context': context,
                })

    return entries


def summarize_logs(entries: list[dict]) -> None:
    """Print a summary of log entries grouped by level."""
    if not entries:
        print("No log entries found.")
        return

    level_counts = {}
    for entry in entries:
        level = entry['level']
        level_counts[level] = level_counts.get(level, 0) + 1

    print("\n=== LOG SUMMARY ===")
    print(f"Total entries: {len(entries)}")
    print(f"Date range: {entries[0]['timestamp']} to {entries[-1]['timestamp']}")
    print("\nBy level:")
    for level, count in sorted(level_counts.items()):
        print(f"  {level:<10} {count}")

    errors = [e for e in entries if e['level'] == 'ERROR']
    if errors:
        print(f"\n=== ERRORS ({len(errors)}) ===")
        for entry in errors:
            print(f"  [{entry['timestamp']}] {entry['message'][:120]}")


if __name__ == '__main__':
    print("Parsing Laravel log file...")
    entries = parse_log_file('logs/sample.log')
    summarize_logs(entries)
    print(f"\nDone. Total parsed: {len(entries)} entries")
