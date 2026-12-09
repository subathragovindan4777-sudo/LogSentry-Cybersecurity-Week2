# LogSentry — Week 2: Detecting Repeated Failed Logins

## Project Overview
LogSentry is a Python-based authentication log analyzer that detects repeated failed login attempts.

This project extends the Week 1 log parser by identifying suspicious login activity and detecting possible brute-force attacks.

## Project Objective
The main objective is to identify an IP address with 5 or more failed login attempts within a 2-minute time window.

## Project Files
- `logsentry.py` — Parses authentication logs and detects suspicious login attempts.
- `sample_auth.log` — Contains sample authentication records.
- `test_logsentry.py` — Contains automated test cases.
- `README.md` — Project documentation.

## Features
- Reads authentication log files.
- Counts successful and failed login attempts.
- Identifies malformed log entries.
- Tracks failed login attempts by IP address.
- Tracks failed login attempts by username.
- Displays the top 5 IP addresses with failed logins.
- Detects possible brute-force attacks.

## Requirements
- Python 3.8 or newer.
- Pytest for running automated tests.

## How to Run

Open the terminal in the project folder.

Run:

```bash
python logsentry.py
```

To analyze another log file:

```bash
python logsentry.py path/to/your_file.log
```

## Detection Configuration

The detection settings are defined in `logsentry.py`:

```python
FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2
```

This means an IP address is flagged when it has 5 or more failed login attempts within 2 minutes.

## Run Automated Tests

Install pytest:

```bash
python -m pip install pytest
```

Run the tests:

```bash
python -m pytest -v
```

## Testing Results

All 5 automated test cases passed successfully.

**Test Status: PASSED**

## Sample Detection Result

The program successfully detected suspicious login activity:

- Suspicious IP: `192.168.1.99`
- Failed Attempts: 5
- Time Window: 2 minutes
- Detection Status: Brute-force detected!

## Legal and Ethical Note

This project uses generated sample log data and private/example IP addresses.

Only analyze logs from systems you own or have explicit permission to access.

Do not upload real usernames, public IP addresses, passwords, or other personal data to a public repository.