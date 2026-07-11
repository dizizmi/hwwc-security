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
    Handles Laravel's double-escaped backslashes in JSON context.
    """
    # Find where JSON context starts
    json_start = message.find('{"')

    if json_start == -1:
        return message.strip(), {}

    text = message[:json_start].strip()
    json_str = message[json_start:].strip()

    # Remove trailing newline if present
    json_str = json_str.rstrip('\n').rstrip()

    # Try multiple parsing strategies
    context = {}

    # Strategy 1 - parse as-is
    try:
        context = json.loads(json_str)
        return text, context
    except json.JSONDecodeError:
        pass

    # Strategy 2 - extract just simple key:value pairs using regex
    # This handles malformed JSON by extracting what we can
    try:
        # Extract userId specifically since that's what we need
        user_id_match = re.search(r'"userId"\s*:\s*(\d+)', json_str)
        if user_id_match:
            context['userId'] = int(user_id_match.group(1))
    except Exception:
        pass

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
