"""
validator.py
THE ARZENS Internship Program -- AI, Automation & Security Track
Technical 2: Python Schema Validator

Validates synthetic security-event records against schema.json (Technical 1).
Explicitly rejects and clearly reports any record missing required
'confidence' or 'approval' fields, in addition to normal schema validation.

Usage:
    python3 validator.py
    python3 validator.py --schema path/to/schema.json
"""

import argparse
import json
import os
import sys

try:
    from jsonschema import Draft7Validator
except ImportError:  # pragma: no cover
    print(
        "This script requires the 'jsonschema' package.\n"
        "Install it with: pip install jsonschema"
    )
    sys.exit(1)


# ---------------------------------------------------------------------------
# Synthetic sample event records
# ---------------------------------------------------------------------------
# Three records are required:
#   1. record_valid   -> fully valid, passes schema validation
#   2. record_missing_confidence -> missing the 'confidence' section entirely
#   3. record_missing_approval   -> missing the 'approval' section entirely
# ---------------------------------------------------------------------------

record_valid = {
    "event": {
        "event_id": "EVT-2026-000123",
        "timestamp": "2026-07-10T14:32:00Z",
        "source": "EDR",
        "event_type": "malware_detection",
        "severity": "high",
        "description": "Suspicious executable detected on finance workstation.",
        "affected_asset": "WKSTN-FIN-014",
    },
    "enrichment": {
        "threat_intel_matches": [
            {
                "indicator": "185.220.101.7",
                "indicator_type": "ip",
                "source_feed": "MISP",
                "reputation_score": 92,
            }
        ],
        "asset_context": {
            "owner": "Finance IT",
            "business_criticality": "high",
            "environment": "production",
        },
        "related_events": ["EVT-2026-000110"],
        "enrichment_completed_at": "2026-07-10T14:33:05Z",
    },
    "confidence": {
        "score": 0.88,
        "level": "high",
        "applies_to": ["event.severity", "enrichment.threat_intel_matches"],
        "model_version": "triage-model-v3.2",
    },
    "approval": {
        "approval_status": "pending",
        "approver_id": None,
        "approval_timestamp": None,
        "recommended_action": "isolate_host",
    },
    "audit_trail": [
        {
            "actor": "edr-agent-01",
            "actor_type": "system",
            "action": "event_created",
            "timestamp": "2026-07-10T14:32:00Z",
        },
        {
            "actor": "enrichment-service",
            "actor_type": "system",
            "action": "enrichment_completed",
            "timestamp": "2026-07-10T14:33:05Z",
        },
        {
            "actor": "enrichment-service",
            "actor_type": "system",
            "action": "flagged_for_approval",
            "timestamp": "2026-07-10T14:33:10Z",
            "notes": "High confidence containment recommendation raised for human approval.",
        },
    ],
}

# Missing the entire 'confidence' section.
record_missing_confidence = {
    "event": {
        "event_id": "EVT-2026-000124",
        "timestamp": "2026-07-11T09:15:00Z",
        "source": "cloud-audit-log",
        "event_type": "anomalous_login",
        "severity": "medium",
    },
    "enrichment": {
        "threat_intel_matches": [],
        "asset_context": {
            "owner": "Cloud Platform Team",
            "business_criticality": "medium",
            "environment": "production",
        },
        "related_events": [],
    },
    # "confidence" section intentionally omitted
    "approval": {
        "approval_status": "pending",
        "approver_id": None,
        "approval_timestamp": None,
    },
    "audit_trail": [
        {
            "actor": "iam-monitor",
            "actor_type": "system",
            "action": "event_created",
            "timestamp": "2026-07-11T09:15:00Z",
        }
    ],
}

# Missing the entire 'approval' section.
record_missing_approval = {
    "event": {
        "event_id": "EVT-2026-000125",
        "timestamp": "2026-07-12T22:47:00Z",
        "source": "firewall",
        "event_type": "data_exfiltration",
        "severity": "critical",
        "affected_asset": "DB-PROD-02",
    },
    "enrichment": {
        "threat_intel_matches": [
            {
                "indicator": "exfil-drop.example.net",
                "indicator_type": "domain",
                "source_feed": "internal-blocklist",
            }
        ],
        "asset_context": {
            "owner": "Data Platform",
            "business_criticality": "mission_critical",
            "environment": "production",
        },
        "related_events": [],
    },
    "confidence": {
        "score": 0.95,
        "level": "high",
        "applies_to": ["event.event_type"],
    },
    # "approval" section intentionally omitted
    "audit_trail": [
        {
            "actor": "firewall-sensor-07",
            "actor_type": "system",
            "action": "event_created",
            "timestamp": "2026-07-12T22:47:00Z",
        }
    ],
}

SAMPLE_RECORDS = [
    ("record_valid", record_valid),
    ("record_missing_confidence", record_missing_confidence),
    ("record_missing_approval", record_missing_approval),
]


# ---------------------------------------------------------------------------
# Validation logic
# ---------------------------------------------------------------------------

REQUIRED_TOP_LEVEL_SECTIONS = ("confidence", "approval")


def load_schema(schema_path):
    """Load and return the JSON Schema from disk."""
    with open(schema_path, "r", encoding="utf-8") as f:
        return json.load(f)


def check_required_sections(record):
    """
    Explicitly check for missing 'confidence' or 'approval' sections.

    This is called out separately from generic schema validation because the
    assignment requires the validator to *clearly* identify these two
    sections by name -- generic jsonschema errors can be harder to read.

    Returns a list of human-readable error strings (empty if none missing).
    """
    errors = []
    for section in REQUIRED_TOP_LEVEL_SECTIONS:
        if section not in record:
            errors.append(f"Missing required field: '{section}'")
    return errors


def validate_record(record, validator):
    """
    Validate a single record.

    Returns a tuple: (is_valid: bool, errors: list[str])
    """
    errors = []

    # 1. Explicit, readable check for the two fields the assignment
    #    specifically requires us to catch (confidence / approval).
    errors.extend(check_required_sections(record))

    # 2. Full schema validation (catches everything else: bad types,
    #    missing nested required fields, bad enum values, etc.)
    for schema_error in sorted(validator.iter_errors(record), key=str):
        path = ".".join(str(p) for p in schema_error.path) or "(root)"
        errors.append(f"Schema violation at '{path}': {schema_error.message}")

    is_valid = len(errors) == 0
    return is_valid, errors


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Validate security event records against schema.json")
    default_schema_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.json")
    parser.add_argument(
        "--schema",
        default=default_schema_path,
        help="Path to the JSON Schema file (default: schema.json next to this script)",
    )
    args = parser.parse_args()

    schema = load_schema(args.schema)
    Draft7Validator.check_schema(schema)  # fail fast if schema itself is broken
    validator = Draft7Validator(schema)

    print(f"Validating {len(SAMPLE_RECORDS)} sample record(s) against '{args.schema}'\n")

    pass_count = 0
    for name, record in SAMPLE_RECORDS:
        is_valid, errors = validate_record(record, validator)
        status = "PASS" if is_valid else "FAIL"
        print(f"[{status}] {name}")
        if is_valid:
            pass_count += 1
        else:
            for err in errors:
                print(f"    - {err}")
        print()

    print("Summary:")
    print(f"  {pass_count}/{len(SAMPLE_RECORDS)} record(s) passed validation.")

    # Sanity check the two "intentionally broken" fixtures behave as designed.
    expected_failures = {"record_missing_confidence", "record_missing_approval"}
    actual_failures = {
        name for name, record in SAMPLE_RECORDS if not validate_record(record, validator)[0]
    }
    if expected_failures.issubset(actual_failures):
        print("  Confidence/approval rejection behavior verified as expected.")
    else:
        print("  WARNING: expected fixtures did not fail as anticipated -- check the schema/records.")


if __name__ == "__main__":
    main()
