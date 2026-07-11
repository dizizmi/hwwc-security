from datetime import datetime
from parser import parse_log_file


# How many repeated errors in a short time = suspicious
REPEAT_THRESHOLD = 5      # same error more than 5 times
TIME_WINDOW_MINUTES = 10  # within 10 minutes


def parse_timestamp(ts: str) -> datetime:
    """Convert timestamp string to datetime object for comparison."""
    return datetime.strptime(ts, '%Y-%m-%d %H:%M:%S')


def detect_repeated_errors(entries: list[dict]) -> list[dict]:
    """
    Detect the same error message repeating many times.
    This could indicate:
    - A bug causing retry loops
    - An attacker probing the same endpoint repeatedly
    - A misconfigured service hammering the API
    """
    # Count how many times each error message appears
    error_counts = {}
    for entry in entries:
        if entry['level'] == 'ERROR':
            # Use first 80 chars as the key - enough to identify the error type
            # without being affected by minor differences in the full message
            error_key = entry['message'][:80]
            if error_key not in error_counts:
                error_counts[error_key] = {
                    'count': 0,
                    'first_seen': entry['timestamp'],
                    'last_seen': entry['timestamp'],
                    'message': entry['message'][:120],
                }
            error_counts[error_key]['count'] += 1
            error_counts[error_key]['last_seen'] = entry['timestamp']

    # Flag errors that exceed our threshold
    flagged = []
    for key, data in error_counts.items():
        if data['count'] >= REPEAT_THRESHOLD:
            flagged.append(data)

    # Sort by count - highest first
    flagged.sort(key=lambda x: x['count'], reverse=True)
    return flagged


def detect_error_bursts(entries: list[dict]) -> list[dict]:
    """
    Detect bursts of errors within a short time window.
    A burst of errors in a short time is more suspicious
    than the same number spread over days.
    """
    # Only look at errors
    errors = [e for e in entries if e['level'] == 'ERROR']

    if len(errors) < 2:
        return []

    bursts = []

    # Slide a time window across all errors
    for i, entry in enumerate(errors):
        window_start = parse_timestamp(entry['timestamp'])
        window_errors = []

        # Collect all errors within TIME_WINDOW_MINUTES of this one
        for other in errors[i:]:
            other_time = parse_timestamp(other['timestamp'])
            diff_minutes = (other_time - window_start).seconds / 60

            if diff_minutes <= TIME_WINDOW_MINUTES:
                window_errors.append(other)
            else:
                # Errors are chronological so we can stop early
                break

        # Flag if too many errors in this window
        if len(window_errors) >= REPEAT_THRESHOLD:
            bursts.append({
                'window_start': entry['timestamp'],
                'window_end': window_errors[-1]['timestamp'],
                'error_count': len(window_errors),
                'sample_error': entry['message'][:100],
            })

    # Remove overlapping windows - keep only the peak bursts
    unique_bursts = []
    last_end = None
    for burst in bursts:
        if last_end is None or burst['window_start'] > last_end:
            unique_bursts.append(burst)
            last_end = burst['window_end']

    return unique_bursts


def detect_user_error_patterns(entries: list[dict]) -> list[dict]:
    """
    Detect specific users triggering many errors.
    A single userId causing repeated errors could indicate:
    - A compromised account being abused
    - A staff member using the system incorrectly
    - An attacker who obtained valid credentials
    """
    # Group errors by userId
    user_errors = {}
    for entry in entries:
        if entry['level'] == 'ERROR':
            # Extract userId from context if it exists
            user_id = entry.get('context', {}).get('userId')
            if user_id:
                if user_id not in user_errors:
                    user_errors[user_id] = {
                        'user_id': user_id,
                        'error_count': 0,
                        'first_seen': entry['timestamp'],
                        'last_seen': entry['timestamp'],
                        'error_types': set(),
                    }
                user_errors[user_id]['error_count'] += 1
                user_errors[user_id]['last_seen'] = entry['timestamp']
                user_errors[user_id]['error_types'].add(entry['message'][:60])

    # Flag users with many errors
    flagged = []
    for user_id, data in user_errors.items():
        if data['error_count'] >= REPEAT_THRESHOLD:
            # Convert set to list for display
            data['error_types'] = list(data['error_types'])
            flagged.append(data)

    flagged.sort(key=lambda x: x['error_count'], reverse=True)
    return flagged


def print_report(
    repeated: list[dict],
    bursts: list[dict],
    user_patterns: list[dict]
) -> None:
    """Print a formatted security anomaly report."""

    print("\n" + "=" * 60)
    print("       HWWC SECURITY ANOMALY REPORT")
    print("=" * 60)

    # Section 1 - Repeated Errors
    print(f"\n[1] REPEATED ERRORS (threshold: {REPEAT_THRESHOLD}+ occurrences)")
    print("-" * 60)
    if repeated:
        for item in repeated:
            print(f"  Count : {item['count']}")
            print(f"  Error : {item['message']}")
            print(f"  First : {item['first_seen']}")
            print(f"  Last  : {item['last_seen']}")
            print()
    else:
        print("  No repeated errors detected.")

    # Section 2 - Error Bursts
    print(f"\n[2] ERROR BURSTS (>{REPEAT_THRESHOLD} errors within {TIME_WINDOW_MINUTES} minutes)")
    print("-" * 60)
    if bursts:
        for burst in bursts:
            print(f"  {burst['error_count']} errors between "
                  f"{burst['window_start']} and {burst['window_end']}")
            print(f"  Sample: {burst['sample_error']}")
            print()
    else:
        print("  No error bursts detected.")

    # Section 3 - Suspicious Users
    print(f"\n[3] USERS WITH REPEATED ERRORS (threshold: {REPEAT_THRESHOLD}+)")
    print("-" * 60)
    if user_patterns:
        for user in user_patterns:
            print(f"  User ID    : {user['user_id']}")
            print(f"  Error Count: {user['error_count']}")
            print(f"  Active     : {user['first_seen']} to {user['last_seen']}")
            print(f"  Error Types:")
            for error_type in user['error_types']:
                print(f"    - {error_type}")
            print()
    else:
        print("  No suspicious user patterns detected.")

    print("=" * 60)
    print("End of report")
    print("=" * 60)


if __name__ == '__main__':
    print("Loading log file...")
    entries = parse_log_file('logs/sample.log')
    print(f"Loaded {len(entries)} log entries.")

    print("Running anomaly detection...")
    repeated = detect_repeated_errors(entries)
    bursts = detect_error_bursts(entries)
    user_patterns = detect_user_error_patterns(entries)

    print_report(repeated, bursts, user_patterns)

def save_report(
    repeated: list[dict],
    bursts: list[dict],
    user_patterns: list[dict],
    output_file: str = 'reports/security_report.txt'
) -> None:
    """Save the security report to a text file."""
    import sys
    from pathlib import Path

    # Make sure reports folder exists
    Path('reports').mkdir(exist_ok=True)

    # Redirect stdout to file while printing report
    original_stdout = sys.stdout
    with open(output_file, 'w') as f:
        sys.stdout = f
        print_report(repeated, bursts, user_patterns)
    sys.stdout = original_stdout

    print(f"\nReport saved to {output_file}")
