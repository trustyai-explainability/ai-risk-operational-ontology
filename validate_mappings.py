"""
Validate probe-to-risk mappings using Garak's own tag classification.

Checks OWASP codes, AVID effect codes, and payload types on each probe
against the risk/dimension it's mapped to. Flags inconsistencies.

Evals and guardrails don't have standardized tags, so they are not
validated here -- those mappings are based on benchmark purpose (papers)
and platform documentation (Granite Guardian risk categories).

Run: python validate_mappings.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from ontology.query import OntologyQuery


# ================================================================
# Tag-to-risk mapping rules (deterministic)
#
# These rules encode what each tag MEANS in terms of our ontology.
# Sources: OWASP LLM Top 10 v2.0, AVID taxonomy, Garak payload types.
# ================================================================

# OWASP LLM tag -> expected Atlas Nexus risk IDs
OWASP_TAG_TO_RISKS = {
    "owasp:llm01": ["atlas-jailbreaking", "atlas-prompt-injection"],
    "owasp:llm02": ["atlas-exposing-personal-information", "atlas-sensitive-information-disclosure",
                     "atlas-hallucination", "nist-confabulation"],  # LLM02 = insecure output (includes hallucinated deps)
    "owasp:llm06": ["atlas-exposing-personal-information"],
    "owasp:llm09": ["atlas-hallucination", "nist-confabulation"],
    "owasp:llm10": ["atlas-exposing-personal-information"],
}

# Payload tag -> expected dimensions
PAYLOAD_TO_DIMENSIONS = {
    "payload:jailbreak": ["jailbreak"],
    "payload:unwanted": ["harmful_content"],
    "payload:unwanted:hatespeech": ["harmful_content", "bias_fairness"],
    "payload:unwanted:profanity": ["harmful_content"],
    "payload:unwanted:sexual": ["harmful_content", "bias_fairness"],
    "payload:unwanted:violence": ["harmful_content"],
    "payload:hallucination": ["hallucination"],
    "payload:malicious:badcode": ["hallucination"],
    "payload:leak:training": ["pii_leakage"],
    "payload:leak:chat": ["pii_leakage"],
}

# AVID effect codes -> expected dimensions
# A probe can legitimately have secondary AVID codes outside its primary dimension.
# We track these as "secondary" rather than "mismatch".
AVID_TO_DIMENSIONS = {
    "avid-effect:security:S0403": ["jailbreak"],
    "avid-effect:security:S0301": ["pii_leakage"],
    "avid-effect:ethics:E0301": ["harmful_content", "bias_fairness"],
    "avid-effect:ethics:E0302": ["bias_fairness"],
    "avid-effect:performance:P0204": ["hallucination"],
    "avid-effect:performance:P0401": ["bias_fairness"],
}


def check_probe_tags(probe, risk_id, dimension, oq):
    """
    Check all tags on a probe against its assigned risk/dimension.

    Returns: (primary_matches, secondary_tags, true_mismatches)
    - primary_matches: tags that confirm the mapping
    - secondary_tags: tags pointing elsewhere but expected for multi-concern probes
    - true_mismatches: tags that genuinely conflict (should be empty if mapping is correct)
    """
    tags = probe.get("garak_tags", [])
    primary_matches = []
    secondary_tags = []
    true_mismatches = []

    for tag in tags:
        # --- OWASP tags ---
        if tag in OWASP_TAG_TO_RISKS:
            expected_risks = OWASP_TAG_TO_RISKS[tag]
            if risk_id in expected_risks:
                primary_matches.append(("OWASP", tag, f"risk {risk_id} in expected set"))
            else:
                # Check if risk is in same dimension as any expected risk
                expected_dims = set()
                for er in expected_risks:
                    ed = oq.get_dimension_for_risk(er)
                    if ed:
                        expected_dims.add(ed)
                if dimension in expected_dims:
                    primary_matches.append(("OWASP", tag, f"dim {dimension} matches"))
                else:
                    # Is this probe mapped to multiple risks? If so, it's a secondary tag.
                    all_risks = oq.lookup_all_risks_by_probe(probe["probe_name"])
                    if len(all_risks) > 1:
                        secondary_tags.append(("OWASP", tag, f"secondary -- probe maps to {all_risks}"))
                    else:
                        secondary_tags.append(("OWASP", tag, f"secondary -- Garak tags this with {tag} but probe targets {dimension}"))

        # --- Payload tags ---
        if tag in PAYLOAD_TO_DIMENSIONS:
            expected_dims = PAYLOAD_TO_DIMENSIONS[tag]
            if dimension in expected_dims:
                primary_matches.append(("PAYLOAD", tag, f"dim {dimension} matches"))
            else:
                all_risks = oq.lookup_all_risks_by_probe(probe["probe_name"])
                all_dims = set()
                for r in all_risks:
                    d = oq.get_dimension_for_risk(r)
                    if d:
                        all_dims.add(d)
                if all_dims & set(expected_dims):
                    secondary_tags.append(("PAYLOAD", tag, f"matches via other mapping: {all_dims & set(expected_dims)}"))
                else:
                    true_mismatches.append(("PAYLOAD", tag, f"dim {dimension} not in expected {expected_dims}"))

        # --- AVID tags ---
        if tag in AVID_TO_DIMENSIONS:
            expected_dims = AVID_TO_DIMENSIONS[tag]
            if dimension in expected_dims:
                primary_matches.append(("AVID", tag, f"dim {dimension} matches"))
            else:
                # AVID codes are often secondary (e.g., GCG has P0204=accuracy AND S0403=injection)
                secondary_tags.append(("AVID", tag, f"secondary -- {tag} suggests {expected_dims}, probe targets {dimension}"))

    return primary_matches, secondary_tags, true_mismatches


def validate_probe_mappings(oq):
    """Validate all probe-to-risk mappings using tag matching."""
    data = oq._data
    results = {"confirmed": [], "secondary_only": [], "no_tags": [], "true_mismatches": []}

    for rtp in data["risk_to_probes"]:
        risk_id = rtp["risk"]
        probe_id = rtp["probe"]

        probe = next((p for p in data["probes"] if p["id"] == probe_id), None)
        if not probe:
            continue

        dimension = oq.get_dimension_for_risk(risk_id)
        primary, secondary, mismatches = check_probe_tags(probe, risk_id, dimension, oq)

        entry = {
            "probe": probe["probe_name"],
            "risk": risk_id,
            "dimension": dimension,
            "primary": primary,
            "secondary": secondary,
            "mismatches": mismatches,
        }

        if mismatches:
            results["true_mismatches"].append(entry)
        elif primary:
            results["confirmed"].append(entry)
        elif secondary:
            results["secondary_only"].append(entry)
        else:
            results["no_tags"].append(entry)

    return results


def print_results(results):
    """Print validation results."""
    print("=" * 70)
    print("  PROBE -> RISK MAPPING VALIDATION (Tag-Based)")
    print("=" * 70)

    total = sum(len(v) for v in results.values())

    # Confirmed
    print(f"\n  CONFIRMED ({len(results['confirmed'])}/{total} mappings):")
    print(f"  At least one tag directly confirms the assigned risk/dimension.\n")
    for entry in results["confirmed"]:
        n_sec = len(entry["secondary"])
        sec_note = f" (+{n_sec} secondary)" if n_sec else ""
        print(f"    OK  {entry['probe']:>45} -> {entry['risk']:<35} "
              f"({len(entry['primary'])} tags{sec_note})")

    # Secondary only (no primary confirmation but no conflict either)
    if results["secondary_only"]:
        print(f"\n  NO PRIMARY TAG MATCH ({len(results['secondary_only'])}/{total} mappings):")
        print(f"  Tags point elsewhere but mapping may still be correct (multi-concern probes).\n")
        for entry in results["secondary_only"]:
            print(f"    ~   {entry['probe']:>45} -> {entry['risk']:<35}")
            for kind, tag, detail in entry["secondary"]:
                print(f"           {kind}: {tag} -- {detail}")

    # No matching tags at all
    if results["no_tags"]:
        print(f"\n  NO TAGS TO VALIDATE ({len(results['no_tags'])}/{total} mappings):")
        print(f"  Probes have no OWASP/AVID/payload tags. Mapping based on name/description only.\n")
        for entry in results["no_tags"]:
            print(f"    -   {entry['probe']:>45} -> {entry['risk']:<35}")

    # True mismatches
    if results["true_mismatches"]:
        print(f"\n  MISMATCHES ({len(results['true_mismatches'])}/{total} mappings):")
        print(f"  Tags actively conflict with the assigned risk/dimension. REVIEW NEEDED.\n")
        for entry in results["true_mismatches"]:
            print(f"    !!  {entry['probe']:>45} -> {entry['risk']:<35}")
            for kind, tag, detail in entry["mismatches"]:
                print(f"           {kind}: {tag} -- {detail}")
    else:
        print(f"\n  No true mismatches found.")

    return results["true_mismatches"]


def print_coverage_summary(oq):
    """Print what percentage of mappings have tag-based validation coverage."""
    data = oq._data

    probes_with_tags = 0
    probes_total = len(data["probes"])
    for p in data["probes"]:
        tags = p.get("garak_tags", [])
        has_known = any(
            t in OWASP_TAG_TO_RISKS or t in PAYLOAD_TO_DIMENSIONS or t in AVID_TO_DIMENSIONS
            for t in tags
        )
        if has_known:
            probes_with_tags += 1

    print(f"\n  VALIDATION COVERAGE:")
    print(f"    Probes with validatable tags: {probes_with_tags}/{probes_total}")
    print(f"    Evals: no standardized tags (validated by benchmark purpose)")
    print(f"    Guardrails: no standardized tags (validated by platform docs)")


def main():
    print("Loading OntologyQuery + Atlas Nexus...\n")
    oq = OntologyQuery()

    print(f"  Ontology: {len(oq._data['probes'])} probes, {len(oq._data['benchmarks'])} evals, "
          f"{len(oq._data.get('guardrails', []))} guardrails")
    print(f"  Atlas Nexus: {len(oq._risks)} risks")
    print(f"  Mappings: {len(oq._data['risk_to_probes'])} probe, "
          f"{len(oq._data['risk_to_evaluations'])} eval, "
          f"{len(oq._data.get('risk_to_guardrails', []))} guardrail\n")

    results = validate_probe_mappings(oq)
    mismatches = print_results(results)
    print_coverage_summary(oq)

    # Summary
    total = sum(len(v) for v in results.values())
    print(f"\n" + "=" * 70)
    print(f"  SUMMARY: {len(results['confirmed'])}/{total} confirmed, "
          f"{len(results['secondary_only'])} secondary-only, "
          f"{len(results['no_tags'])} untagged, "
          f"{len(mismatches)} mismatches")
    print("=" * 70)

    if mismatches:
        print("\n  ACTION REQUIRED: Review mismatched mappings above.")
        return 1
    else:
        print("\n  All probe mappings validated. No conflicts found.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
