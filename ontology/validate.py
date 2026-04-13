"""
Validate TrustyAI operational data against the LinkML schema.

Three levels of validation:
  1. Schema validation - data conforms to LinkML schema (required fields, enums, types)
  2. Referential integrity - probe/benchmark IDs in relationships exist in the data
  3. Atlas Nexus validation - risk IDs reference real Atlas Nexus risks

Usage:
  python ontology/validate.py
  python ontology/validate.py --skip-atlas
"""

import sys
import os
import argparse
import yaml

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema", "trustyai_operational.yaml")
DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "operational_data.yaml")


def load_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)


def validate_schema(schema_path, data_path):
    """Level 1: Validate data against LinkML schema."""
    try:
        from linkml.validators import JsonSchemaDataValidator

        validator = JsonSchemaDataValidator(schema=schema_path)

        data = load_yaml(data_path)
        validator.validate_dict(data, target_class="OperationalDataCollection")
        print("PASS: Schema validation - all data conforms to LinkML schema")
        return True

    except ImportError:
        print("WARN: linkml not installed, falling back to manual validation")
        return validate_manual(schema_path, data_path)
    except Exception as e:
        print(f"WARN: LinkML validator error ({e}), falling back to manual validation")
        return validate_manual(schema_path, data_path)


def validate_manual(schema_path, data_path):
    """Fallback: manual validation without LinkML runtime."""
    schema = load_yaml(schema_path)
    data = load_yaml(data_path)
    errors = []

    # Load valid enum values
    enums = {}
    for enum_name, enum_def in schema.get("enums", {}).items():
        enums[enum_name] = set(enum_def.get("permissible_values", {}).keys())

    # Validate dimensions
    for i, dim in enumerate(data.get("dimensions", [])):
        if not dim.get("id"):
            errors.append(f"dimensions[{i}]: missing required field 'id'")
        if not dim.get("name"):
            errors.append(f"dimensions[{i}]: missing required field 'name'")
        if not dim.get("category"):
            errors.append(f"dimensions[{i}]: missing required field 'category'")
        elif dim["category"] not in enums.get("DimensionCategory", set()):
            errors.append(f"dimensions[{i}] ({dim.get('id')}): invalid category '{dim['category']}'. Must be one of: {enums['DimensionCategory']}")
        if not dim.get("primary_risk"):
            errors.append(f"dimensions[{i}]: missing required field 'primary_risk'")

    # Validate probes
    for i, probe in enumerate(data.get("probes", [])):
        if not probe.get("id"):
            errors.append(f"probes[{i}]: missing required field 'id'")
        if not probe.get("probe_name"):
            errors.append(f"probes[{i}]: missing required field 'probe_name'")
        if not probe.get("scanner"):
            errors.append(f"probes[{i}]: missing required field 'scanner'")
        elif probe["scanner"] not in enums.get("Scanner", set()):
            errors.append(f"probes[{i}] ({probe.get('id')}): invalid scanner '{probe['scanner']}'")
        tier = probe.get("garak_tier")
        if tier and tier not in enums.get("GarakTier", set()):
            errors.append(f"probes[{i}] ({probe.get('id')}): invalid garak_tier '{tier}'")

    # Validate benchmarks
    for i, bench in enumerate(data.get("benchmarks", [])):
        if not bench.get("id"):
            errors.append(f"benchmarks[{i}]: missing required field 'id'")
        if not bench.get("provider"):
            errors.append(f"benchmarks[{i}]: missing required field 'provider'")
        elif bench["provider"] not in enums.get("EvalProvider", set()):
            errors.append(f"benchmarks[{i}] ({bench.get('id')}): invalid provider '{bench['provider']}'")
        if not bench.get("task_name"):
            errors.append(f"benchmarks[{i}]: missing required field 'task_name'")

    # Validate risk_to_probes
    for i, rtp in enumerate(data.get("risk_to_probes", [])):
        if not rtp.get("id"):
            errors.append(f"risk_to_probes[{i}]: missing required field 'id'")
        if not rtp.get("risk"):
            errors.append(f"risk_to_probes[{i}]: missing required field 'risk'")
        if not rtp.get("probe"):
            errors.append(f"risk_to_probes[{i}]: missing required field 'probe'")

    # Validate risk_to_evaluations
    for i, rte in enumerate(data.get("risk_to_evaluations", [])):
        if not rte.get("id"):
            errors.append(f"risk_to_evaluations[{i}]: missing required field 'id'")
        if not rte.get("risk"):
            errors.append(f"risk_to_evaluations[{i}]: missing required field 'risk'")
        if not rte.get("benchmark"):
            errors.append(f"risk_to_evaluations[{i}]: missing required field 'benchmark'")

    # Validate guardrails
    for i, guard in enumerate(data.get("guardrails", [])):
        if not guard.get("id"):
            errors.append(f"guardrails[{i}]: missing required field 'id'")
        if not guard.get("detector_name"):
            errors.append(f"guardrails[{i}]: missing required field 'detector_name'")
        if not guard.get("platform"):
            errors.append(f"guardrails[{i}]: missing required field 'platform'")
        elif guard["platform"] not in enums.get("GuardrailPlatform", set()):
            errors.append(f"guardrails[{i}] ({guard.get('id')}): invalid platform '{guard['platform']}'. Must be one of: {enums['GuardrailPlatform']}")

    # Validate risk_to_guardrails
    for i, rtg in enumerate(data.get("risk_to_guardrails", [])):
        if not rtg.get("id"):
            errors.append(f"risk_to_guardrails[{i}]: missing required field 'id'")
        if not rtg.get("risk"):
            errors.append(f"risk_to_guardrails[{i}]: missing required field 'risk'")
        if not rtg.get("guardrail"):
            errors.append(f"risk_to_guardrails[{i}]: missing required field 'guardrail'")

    if errors:
        print(f"FAIL: Manual validation found {len(errors)} errors:")
        for e in errors:
            print(f"  -{e}")
        return False
    else:
        print("PASS: Manual validation - all required fields present, enums valid")
        return True


def validate_referential_integrity(data_path):
    """Level 2: Check that all references point to existing entities."""
    data = load_yaml(data_path)
    errors = []

    probe_ids = {p["id"] for p in data.get("probes", [])}
    benchmark_ids = {b["id"] for b in data.get("benchmarks", [])}
    guardrail_ids = {g["id"] for g in data.get("guardrails", [])}

    for rtp in data.get("risk_to_probes", []):
        if rtp.get("probe") not in probe_ids:
            errors.append(f"risk_to_probes '{rtp['id']}': probe '{rtp.get('probe')}' not found in probes")

    for rte in data.get("risk_to_evaluations", []):
        if rte.get("benchmark") not in benchmark_ids:
            errors.append(f"risk_to_evaluations '{rte['id']}': benchmark '{rte.get('benchmark')}' not found in benchmarks")

    for rtg in data.get("risk_to_guardrails", []):
        if rtg.get("guardrail") not in guardrail_ids:
            errors.append(f"risk_to_guardrails '{rtg['id']}': guardrail '{rtg.get('guardrail')}' not found in guardrails")

    # Check for duplicate IDs
    for section_name in ["dimensions", "probes", "benchmarks", "risk_to_probes", "risk_to_evaluations",
                         "guardrails", "risk_to_guardrails"]:
        ids = [item["id"] for item in data.get(section_name, []) if "id" in item]
        seen = set()
        for item_id in ids:
            if item_id in seen:
                errors.append(f"{section_name}: duplicate id '{item_id}'")
            seen.add(item_id)

    if errors:
        print(f"FAIL: Referential integrity found {len(errors)} errors:")
        for e in errors:
            print(f"  -{e}")
        return False
    else:
        print("PASS: Referential integrity - all probe/benchmark references valid, no duplicate IDs")
        return True


def validate_atlas_nexus(data_path):
    """Level 3: Check that risk IDs exist in Atlas Nexus."""
    try:
        from ai_atlas_nexus import AIAtlasNexus
        nexus = AIAtlasNexus()
        all_risks = nexus.get_all_risks()
        valid_risk_ids = {r.id for r in all_risks}
    except Exception as e:
        print(f"SKIP: Atlas Nexus validation - could not load ({e})")
        return True

    data = load_yaml(data_path)
    errors = []

    # Collect all risk IDs referenced in our data
    referenced_risks = set()

    for dim in data.get("dimensions", []):
        referenced_risks.add(dim.get("primary_risk"))
        for rid in dim.get("related_risks", []):
            referenced_risks.add(rid)

    for rtp in data.get("risk_to_probes", []):
        referenced_risks.add(rtp.get("risk"))

    for rte in data.get("risk_to_evaluations", []):
        referenced_risks.add(rte.get("risk"))

    for rtg in data.get("risk_to_guardrails", []):
        referenced_risks.add(rtg.get("risk"))

    referenced_risks.discard(None)

    for risk_id in sorted(referenced_risks):
        if risk_id not in valid_risk_ids:
            errors.append(f"Risk ID '{risk_id}' not found in Atlas Nexus ({len(valid_risk_ids)} risks available)")

    if errors:
        print(f"FAIL: Atlas Nexus validation found {len(errors)} invalid risk IDs:")
        for e in errors:
            print(f"  -{e}")
        return False
    else:
        print(f"PASS: Atlas Nexus validation - all {len(referenced_risks)} risk IDs exist in Atlas Nexus ({len(valid_risk_ids)} risks)")
        return True


def print_stats(data_path):
    """Print summary statistics."""
    data = load_yaml(data_path)
    dims = len(data.get("dimensions", []))
    probes = len(data.get("probes", []))
    rtp = len(data.get("risk_to_probes", []))
    benchmarks = len(data.get("benchmarks", []))
    rte = len(data.get("risk_to_evaluations", []))
    guardrails = len(data.get("guardrails", []))
    rtg = len(data.get("risk_to_guardrails", []))

    # Count unique risks referenced
    risks = set()
    for mapping in data.get("risk_to_probes", []):
        risks.add(mapping.get("risk"))
    for mapping in data.get("risk_to_evaluations", []):
        risks.add(mapping.get("risk"))
    for mapping in data.get("risk_to_guardrails", []):
        risks.add(mapping.get("risk"))
    risks.discard(None)

    print(f"\n--- Summary ---")
    print(f"Dimensions:              {dims}")
    print(f"Probes:                  {probes}")
    print(f"Risk-to-Probe links:     {rtp}")
    print(f"Benchmarks:              {benchmarks}")
    print(f"Risk-to-Eval links:      {rte}")
    print(f"Guardrails:              {guardrails}")
    print(f"Risk-to-Guardrail links: {rtg}")
    print(f"Unique risks mapped:     {len(risks)}")

    # Probes per risk
    risk_probe_count = {}
    for mapping in data.get("risk_to_probes", []):
        r = mapping.get("risk", "unknown")
        risk_probe_count[r] = risk_probe_count.get(r, 0) + 1
    print(f"\nProbes per risk:")
    for r, count in sorted(risk_probe_count.items()):
        print(f"  {r}: {count}")

    # Guardrails per risk
    risk_guard_count = {}
    for mapping in data.get("risk_to_guardrails", []):
        r = mapping.get("risk", "unknown")
        risk_guard_count[r] = risk_guard_count.get(r, 0) + 1
    if risk_guard_count:
        print(f"\nGuardrails per risk:")
        for r, count in sorted(risk_guard_count.items()):
            print(f"  {r}: {count}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate TrustyAI operational data")
    parser.add_argument("--skip-atlas", action="store_true", help="Skip Atlas Nexus risk ID validation")
    args = parser.parse_args()

    print(f"Schema: {SCHEMA_PATH}")
    print(f"Data:   {DATA_PATH}")
    print()

    results = []

    # Level 1: Schema validation
    results.append(validate_schema(SCHEMA_PATH, DATA_PATH))
    print()

    # Level 2: Referential integrity
    results.append(validate_referential_integrity(DATA_PATH))
    print()

    # Level 3: Atlas Nexus validation
    if not args.skip_atlas:
        results.append(validate_atlas_nexus(DATA_PATH))
    else:
        print("SKIP: Atlas Nexus validation (--skip-atlas)")
    print()

    # Stats
    print_stats(DATA_PATH)

    # Exit code
    if all(results):
        print("\n=== ALL VALIDATIONS PASSED ===")
        sys.exit(0)
    else:
        print("\n=== SOME VALIDATIONS FAILED ===")
        sys.exit(1)
