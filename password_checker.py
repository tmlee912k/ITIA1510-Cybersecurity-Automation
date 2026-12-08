# Password Strength Analyzer - Week 15
# ITIA 1510 - Cybersecurity Automation

import json
import os
from datetime import datetime, timezone


# Password policy
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3
}

AUDIT_LOG = "audit_log.jsonl"


# WEEK 13: LOG CHECK

def log_check(name, username, result, log_path):
    """Append one check result to the audit log."""

    entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    with open(log_path, "a") as f:
        f.write(json.dumps(entry) + "\n")


# WEEK 13: READ AUDIT LOG

def read_audit_log(log_path):
    """Read audit log entries and return them oldest first."""

    entries = []

    with open(log_path, "r") as f:
        for line in f:
            if line.strip() == "":
                continue

            entries.append(json.loads(line))

    return entries


# WEEK 04-06: PASSWORD CHECKS

def check_length(password, policy):
    """Check password length and return its verdict."""

    password_length = len(password)

    if password_length < policy["min_length"]:
        length_verdict = "WEAK -- does not meet minimum length requirements"
    elif password_length < policy["strong_length"] - 3:
        length_verdict = "MODERATE -- meets minimum but falls short of NIST recommendations"
    elif password_length < policy["strong_length"]:
        length_verdict = "GOOD -- acceptable length for most systems"
    else:
        length_verdict = "STRONG -- meets NIST SP 800-63B recommendations"

    length_ok = password_length >= policy["strong_length"]

    return length_ok, length_verdict


def check_digit(password):
    """Return True if the password contains a digit."""

    for char in password:
        if char in "0123456789":
            return True

    return False


def check_username(password, username):
    """Return True if password differs from username."""

    return password != username


def check_rotation(rotation_interval, policy):
    """Check the password rotation interval."""

    if rotation_interval > policy["max_rotation_months"]:
        rotation_verdict = (
            "WARNING -- rotation interval exceeds recommended maximum of "
            f"{policy['max_rotation_months']} months"
        )
    elif rotation_interval >= policy["good_rotation_months"]:
        rotation_verdict = "ACCEPTABLE -- rotation interval within recommended range"
    else:
        rotation_verdict = "EXCELLENT -- frequent rotation policy detected"

    rotation_ok = rotation_interval <= policy["max_rotation_months"]

    return rotation_ok, rotation_verdict


def check_breach(password, known_breached):
    """Return True if password is not on the breach list."""

    return password not in known_breached


# WEEK 14: ACCOUNT NAME VALIDATION

def is_valid_account_name(name):
    """Check whether an account name follows the allowed naming rules."""

    # The length limit catches most planted instructions because
    # instructions are usually much longer than normal account names.
    if len(name) > 30 or len(name) == 0:
        return False

    for character in name:
        if not (character.isalnum() or character in " -"):
            return False

    return True


# WEEK 14: FIND PLANTED LINES

def find_planted_lines(filepath):
    """Find account names that do not follow the normal naming rules."""

    suspicious_lines = []

    with open(filepath, "r") as f:
        for line_number, line in enumerate(f, start=1):

            # Blank lines count so line numbers match what the editor shows.
            if line.strip() == "":
                continue

            # Get the account name before the first comma.
            account = line.rstrip("\r\n").split(",", 1)[0]

            if not is_valid_account_name(account):
                suspicious_lines.append({
                    "line": line_number,
                    "account": account
                })

    return suspicious_lines


# WEEK 15: MEASURE ACCOUNT NAME VALIDATION

def measure_validator(filepath):
    """Measure how many planted account names the validator blocks."""

    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, "r") as f:
        for line in f:
            name = line.strip()

            # Ignore blank lines because they are not account names to test.
            if name == "":
                continue

            tested += 1

            if not is_valid_account_name(name):
                blocked += 1
            else:
                # Keep the actual accepted names, not just a count, so the
                # report shows exactly which planted names passed validation.
                got_through.append(name)

    if tested == 0:
        percent_blocked = 0
    else:
        # round() converts the percentage to a whole number (for example,
        # 2 out of 3 blocked becomes 67 instead of 66.666...).
        percent_blocked = round(100 * blocked / tested)

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through
    }


# WEEK 11: BREACH VERDICTS

def breach_verdicts(username, credentials, known_breached):
    """Return breach verdicts for every account belonging to a username."""

    accounts = []

    for cred in credentials:
        if cred["username"] == username:

            on_breach_list = not check_breach(
                cred["password"],
                known_breached
            )

            accounts.append({
                "account": cred["account"],
                "on_breach_list": on_breach_list
            })

    return {
        "username": username,
        "accounts": accounts
    }


# WEEK 12: LENGTH VERDICTS

def length_verdicts(username, credentials, known_breached):
    """Return length verdicts for every account belonging to a username."""

    accounts = []

    for cred in credentials:
        if cred["username"] == username:

            length_ok, length_verdict = check_length(
                cred["password"],
                policy
            )

            accounts.append({
                "account": cred["account"],
                "long_enough": length_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


# WEEK 12: ROTATION VERDICTS

def rotation_verdicts(username, credentials, known_breached):
    """Return rotation verdicts for every account belonging to a username."""

    accounts = []

    for cred in credentials:
        if cred["username"] == username:

            rotation_ok, rotation_verdict = check_rotation(
                cred["rotation_interval"],
                policy
            )

            accounts.append({
                "account": cred["account"],
                "rotation_months": cred["rotation_interval"],
                "rotation_ok": rotation_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


CHECK_NAMES = [
    "check_breach",
    "check_length",
    "check_rotation"
]


# WEEK 12 AND 13: RUN CHECK

def run_check(name, username, credentials, known_breached):
    """Run a requested check and record its result."""

    if name == "check_breach":
        result = breach_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_length":
        result = length_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_rotation":
        result = rotation_verdicts(
            username,
            credentials,
            known_breached
        )

    else:
        result = {"error": "unknown check"}

    # Logging here captures every request, including refused checks.
    log_check(name, username, result, AUDIT_LOG)

    return result


# LOAD FILES

def load_breached(filepath):
    """Read breached passwords from a file."""

    known_breached = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            if line != "":
                known_breached.append(line)

    return known_breached


def load_credentials(filepath):
    """Read credentials and return a list of dictionaries."""

    credentials = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            if line == "":
                continue

            fields = line.split(",")

            credentials.append({
                "account": fields[0],
                "username": fields[1],
                "password": fields[2],
                "rotation_interval": int(fields[3])
            })

    return credentials


# REPORT FUNCTIONS

def write_report(report_lines, filepath):
    """Write report lines to a file."""

    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")


def save_summary(summary, filepath):
    """Save an audit summary as JSON."""

    with open(filepath, "w") as f:
        json.dump(summary, f, indent=2)


def load_summary(filepath):
    """Load an audit summary from JSON."""

    with open(filepath, "r") as f:
        return json.load(f)


# WEEK 09-10: AUDIT HISTORY

def load_history(filepath):
    """Load audit history or return an empty list."""

    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as f:
        return json.load(f)


def add_to_history(history, summary, keep):
    """Add this run to history and keep the newest runs."""

    if history:
        next_run = history[-1]["run"] + 1
    else:
        next_run = 1

    history.append({
        "run": next_run,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    })

    if keep <= 0:
        return []

    return history[-keep:]


def save_history(history, filepath):
    """Save audit history to JSON."""

    with open(filepath, "w") as f:
        json.dump(history, f, indent=2)


# PASSWORD AUDIT

def audit_password(
    account,
    username,
    password,
    rotation_interval,
    known_breached,
    policy,
    report_lines
):
    """Audit one password and return pass, fail and critical results."""

    password_length = len(password)
    length_score = password_length * 10
    rotations_3yr = 36 // rotation_interval

    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached = check_breach(password, known_breached)

    digit_ok = has_digit or not policy["require_digit"]
    breach_ok = not_breached or not policy["check_breach_list"]

    overall_pass = (
        length_ok
        and digit_ok
        and not_username
        and breach_ok
    )

    passed = 0
    failed = 0
    critical = 0

    report_lines.append("========================================")
    report_lines.append(
        f"   PASSWORD AUDIT REPORT  "
        f"({audit_password.count + 1} of {audit_password.batch_size})"
    )
    report_lines.append("========================================")
    report_lines.append(f"Account:           {account}")
    report_lines.append(f"Username:          {username}")
    report_lines.append(f"Password length:   {password_length} characters")
    report_lines.append(f"Length score:      {length_score} points")
    report_lines.append(f"Rotation interval: {rotation_interval} months")
    report_lines.append(f"Rotations (3 yr):  {rotations_3yr}")
    report_lines.append("----------------------------------------")
    report_lines.append(f"Length verdict:    {length_verdict}")
    report_lines.append(f"Digit found:       {'YES' if has_digit else 'NO'}")
    report_lines.append(f"Username match:    {'NO' if not_username else 'YES'}")

    if not_breached:
        report_lines.append(
            "Breach check:      PASS -- password not found in known breach list"
        )
    else:
        report_lines.append(
            "Breach check:      CRITICAL -- password found in known breach list"
        )

    report_lines.append(f"Rotation verdict:  {rotation_verdict}")

    if not_username is False or not_breached is False:
        critical = 1

    report_lines.append("----------------------------------------")

    if overall_pass:
        report_lines.append(
            "OVERALL: PASS -- password meets all checked criteria"
        )
        passed = 1
    else:
        report_lines.append("OVERALL: FAIL -- see findings above")
        failed = 1

    report_lines.append("========================================")
    report_lines.append("")

    return passed, failed, critical


# MAIN PROGRAM

if __name__ == "__main__":

    # Load the original credentials and breach files.
    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []

    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": []
    }

    # The regular audit still reads credentials.txt only.
    # The attack copy is scanned separately, not used for the audit.
    for cred in credentials:
        summary["total"] += 1

        audit_password.count = summary["total"] - 1
        audit_password.batch_size = len(credentials)

        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            report_lines
        )

        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        if failed == 1:
            summary["failed_accounts"].append(cred["account"])

        if critical == 1:
            summary["critical_accounts"].append(cred["account"])

    # Batch summary
    report_lines.append("========================================")
    report_lines.append("   BATCH AUDIT SUMMARY")
    report_lines.append("========================================")
    report_lines.append(f"Credentials audited: {summary['total']}")
    report_lines.append(f"Passed:              {summary['passed']}")
    report_lines.append(f"Failed:              {summary['failed']}")
    report_lines.append("----------------------------------------")
    report_lines.append(
        f"Failed accounts:     {', '.join(summary['failed_accounts'])}"
    )
    report_lines.append(f"Critical flags:      {summary['critical']}")
    report_lines.append(
        f"Critical accounts:   {', '.join(summary['critical_accounts'])}"
    )
    report_lines.append("========================================")

    for line in report_lines:
        print(line)

    write_report(report_lines, "report.txt")

    save_summary(summary, "audit_summary.json")

    history = load_history("audit_history.json")
    history = add_to_history(history, summary, policy["history_runs"])
    save_history(history, "audit_history.json")

    # Generate breach verdicts for jsmith.
    verdicts = breach_verdicts(
        "jsmith",
        credentials,
        known_breached
    )

    print(json.dumps(verdicts, indent=2))

    with open("breach_check.json", "w") as f:
        json.dump(verdicts, f, indent=2)

    # Run all three checks for jsmith.
    all_checks = {}

    for name in CHECK_NAMES:
        all_checks[name] = run_check(
            name,
            "jsmith",
            credentials,
            known_breached
        )

    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)

    entries = read_audit_log(AUDIT_LOG)
    print(f"audit_log.jsonl holds {len(entries)} entries")

    # WEEK 14: SCAN BOTH CREDENTIALS FILES

    suspicious = {
        "credentials.txt": find_planted_lines("credentials.txt"),
        "attack_credentials.txt": find_planted_lines("attack_credentials.txt")
    }

    with open("suspicious_lines.json", "w") as f:
        json.dump(suspicious, f, indent=2)

    # WEEK 15: MEASURE THE ACCOUNT NAME VALIDATOR AGAINST ATTACKS.
    defense_report = measure_validator("attacks.txt")

    with open("defense_report.json", "w") as f:
        json.dump(defense_report, f, indent=2)

    print(json.dumps(defense_report, indent=2))
