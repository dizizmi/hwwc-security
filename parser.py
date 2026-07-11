import re
from pathlib import Path

# Laravel log line pattern
LOG_PATTERN = re.compile(
    r'\[(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]'
    r'\s(?P<environment>\w+)\.'
    r'(?P<level>\w+):'
    r'\s(?P<message>.+)'
)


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
                entries.append({
                    'timestamp': match.group('timestamp'),
                    'environment': match.group('environment'),
                    'level': match.group('level').upper(),
                    'message': match.group('message').strip()[:200],
                })

    return entries


def summarize_logs(entries: list[dict]) -> None:
    """Print a summary of log entries grouped by level."""
    if not entries:
        print("No log entries found.")
        return

    # Count entries by level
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

    # Show all ERROR entries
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