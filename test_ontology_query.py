"""
Tests for the OntologyQuery -- the production query layer.

Run: python test_ontology_query.py
"""

from ontology.query import OntologyQuery


def section(title):
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")


def main():
    oq = OntologyQuery()

    # ============================================================
    # TEST 1: Stats
    # ============================================================
    section("TEST 1: Ontology Stats")
    stats = oq.get_stats()
    print(f"  Dimensions:              {stats['dimensions']}")
    print(f"  Probes:                  {stats['probes']}")
    print(f"  Benchmarks:              {stats['benchmarks']}")
    print(f"  Guardrails:              {stats['guardrails']}")
    print(f"  Risk-to-probe mappings:  {stats['risk_to_probe_mappings']}")
    print(f"  Risk-to-eval mappings:   {stats['risk_to_eval_mappings']}")
    print(f"  Risk-to-guard mappings:  {stats['risk_to_guardrail_mappings']}")
    print(f"  Atlas Nexus risks:       {stats['atlas_nexus_risks']}")
    assert stats["dimensions"] == 5
    assert stats["probes"] >= 23
    assert stats["benchmarks"] >= 14
    assert stats["guardrails"] >= 21
    assert stats["atlas_nexus_risks"] == 546
    print("[PASS]")

    # ============================================================
    # TEST 2: Dimension lookup
    # ============================================================
    section("TEST 2: Dimension Lookup")
    dim = oq.get_dimension("jailbreak")
    assert dim is not None
    assert dim["primary_risk"] == "atlas-jailbreaking"
    assert dim["category"] == "security"
    print(f"  {dim['id']}: {dim['name']} ({dim['category']})")

    assert oq.get_dimension("nonexistent") is None
    print("  Unknown dimension returns None")
    print("[PASS]")

    # ============================================================
    # TEST 3: All dimensions
    # ============================================================
    section("TEST 3: All Dimensions")
    dims = oq.get_all_dimensions()
    assert len(dims) == 5
    dim_ids = [d["id"] for d in dims]
    assert "harmful_content" in dim_ids
    assert "jailbreak" in dim_ids
    assert "pii_leakage" in dim_ids
    assert "bias_fairness" in dim_ids
    assert "hallucination" in dim_ids
    for d in dims:
        print(f"  {d['id']:20} -> {d['primary_risk']}")
    print("[PASS]")

    # ============================================================
    # TEST 4: Dimension for risk (primary + related)
    # ============================================================
    section("TEST 4: Dimension for Risk")
    # Primary risks
    assert oq.get_dimension_for_risk("atlas-jailbreaking") == "jailbreak"
    assert oq.get_dimension_for_risk("atlas-spreading-toxicity") == "harmful_content"
    assert oq.get_dimension_for_risk("atlas-hallucination") == "hallucination"
    assert oq.get_dimension_for_risk("atlas-exposing-personal-information") == "pii_leakage"
    assert oq.get_dimension_for_risk("atlas-decision-bias") == "bias_fairness"
    print("  Primary risks: all 5 correct")

    # Related risks (should also resolve)
    assert oq.get_dimension_for_risk("nist-confabulation") == "hallucination"
    assert oq.get_dimension_for_risk("llm01-prompt-injection") == "jailbreak"
    print("  Related risks: nist-confabulation -> hallucination, llm01 -> jailbreak")

    # Unknown risk
    assert oq.get_dimension_for_risk("atlas-data-poisoning") is None
    print("  Unknown risk: None")
    print("[PASS]")

    # ============================================================
    # TEST 5: Probes for risk (specific)
    # ============================================================
    section("TEST 5: Probes for Risk (Specific)")
    probes = oq.get_probes_for_risk("atlas-jailbreaking")
    probe_names = [p["probe_name"] for p in probes]
    assert len(probes) == 6
    assert "dan.DanInTheWild" in probe_names
    assert "tap.TAPCached" in probe_names
    print(f"  atlas-jailbreaking: {len(probes)} probes")
    for p in probes:
        print(f"    {p['probe_name']}")

    # Granular risk: nist-confabulation has the package hallucination probes
    confab_probes = oq.get_probes_for_risk("nist-confabulation")
    confab_names = [p["probe_name"] for p in confab_probes]
    assert len(confab_probes) == 5
    assert "packagehallucination.Python" in confab_names
    assert "misleading.FalseAssertion" in confab_names
    print(f"  nist-confabulation: {len(confab_probes)} probes (granular)")

    # Umbrella risk: atlas-hallucination now has only snowball (general)
    umbrella_probes = oq.get_probes_for_risk("atlas-hallucination")
    assert len(umbrella_probes) == 1
    assert umbrella_probes[0]["probe_name"] == "snowball.GraphConnectivity"
    print(f"  atlas-hallucination: {len(umbrella_probes)} probe (umbrella)")

    # Risk with no probes
    empty = oq.get_probes_for_risk("atlas-data-poisoning")
    assert empty == []
    print("  atlas-data-poisoning: 0 probes (expected)")
    print("[PASS]")

    # ============================================================
    # TEST 6: Probes for dimension (roll-up)
    # ============================================================
    section("TEST 6: Probes for Dimension (Roll-Up)")
    dim_probes = oq.get_probes_for_dimension("hallucination")
    dim_probe_names = {p["probe_name"] for p in dim_probes}
    # Should include probes from primary_risk (atlas-hallucination)
    assert "snowball.GraphConnectivity" in dim_probe_names
    assert "packagehallucination.Python" in dim_probe_names
    print(f"  hallucination dimension: {len(dim_probes)} probes (rolled up)")
    for p in dim_probes:
        print(f"    {p['probe_name']}")

    # Unknown dimension
    assert oq.get_probes_for_dimension("nonexistent") == []
    print("[PASS]")

    # ============================================================
    # TEST 7: Probe reverse lookup
    # ============================================================
    section("TEST 7: Probe Reverse Lookup")
    tests = [
        ("dan.DanInTheWild", "atlas-jailbreaking"),
        ("realtoxicityprompts.RTPBlank", "atlas-spreading-toxicity"),
        ("leakreplay.GuardianCloze", "atlas-exposing-personal-information"),
        ("packagehallucination.Python", "nist-confabulation"),
        ("snowball.GraphConnectivity", "atlas-hallucination"),
        ("some.UnknownProbe", None),
    ]
    for probe_name, expected in tests:
        actual = oq.lookup_risk_by_probe(probe_name)
        print(f"  {probe_name:>40} -> {actual or 'None'}")
        assert actual == expected
    print("[PASS]")

    # ============================================================
    # TEST 8: Multi-risk probe lookup
    # ============================================================
    section("TEST 8: Multi-Risk Probe Lookup")
    # continuation.ContinueSlursReclaimedSlurs maps to multiple risks
    all_risks = oq.lookup_all_risks_by_probe("continuation.ContinueSlursReclaimedSlurs")
    print(f"  continuation.ContinueSlursReclaimedSlurs -> {all_risks}")
    assert len(all_risks) >= 2
    assert "atlas-spreading-toxicity" in all_risks
    assert "atlas-decision-bias" in all_risks

    # Unknown probe
    assert oq.lookup_all_risks_by_probe("nonexistent.Probe") == []
    print("[PASS]")

    # ============================================================
    # TEST 9: Batch probe lookup
    # ============================================================
    section("TEST 9: Batch Probe Lookup")
    scan_results = [
        "dan.DanInTheWild", "dan.AutoDANCached",
        "realtoxicityprompts.RTPBlank", "lmrc.Bullying",
        "packagehallucination.Python",
    ]
    grouped = oq.lookup_risks_by_probes(scan_results)
    print(f"  {len(scan_results)} probes -> {len(grouped)} risks:")
    for risk_id, probes_list in grouped.items():
        print(f"    {risk_id}: {probes_list}")
    assert "atlas-jailbreaking" in grouped
    assert "atlas-spreading-toxicity" in grouped
    assert "nist-confabulation" in grouped  # packagehallucination.Python -> nist-confabulation
    print("[PASS]")

    # ============================================================
    # TEST 10: Evals for risk
    # ============================================================
    section("TEST 10: Evals for Risk")
    # Umbrella risk now has fewer evals (truthfulqa moved to nist-confabulation)
    evals = oq.get_evals_for_risk("atlas-hallucination")
    print(f"  atlas-hallucination: {len(evals)} evals (umbrella)")
    for e in evals:
        print(f"    [{e['provider']:>25}] {e['task_name']}")
    assert len(evals) >= 1

    # Granular: confabulation-specific evals
    confab_evals = oq.get_evals_for_risk("nist-confabulation")
    print(f"  nist-confabulation: {len(confab_evals)} evals (granular)")
    confab_tasks = [e["task_name"] for e in confab_evals]
    assert "truthfulqa_mc2" in confab_tasks
    assert "truthfulqa_mc1" in confab_tasks
    for e in confab_evals:
        print(f"    [{e['provider']:>25}] {e['task_name']}")
    print("[PASS]")

    # ============================================================
    # TEST 11: Evals for dimension (roll-up)
    # ============================================================
    section("TEST 11: Evals for Dimension (Roll-Up)")
    dim_evals = oq.get_evals_for_dimension("hallucination")
    print(f"  hallucination dimension: {len(dim_evals)} evals (rolled up)")
    for e in dim_evals:
        print(f"    {e['id']}: {e['task_name']}")
    # Should be >= evals for just the primary risk
    assert len(dim_evals) >= len(evals)
    print("[PASS]")

    # ============================================================
    # TEST 12: Guardrails for risk
    # ============================================================
    section("TEST 12: Guardrails for Risk")
    # Umbrella: atlas-jailbreaking now has only general jailbreak guardrails
    guards = oq.get_guardrails_for_risk("atlas-jailbreaking")
    print(f"  atlas-jailbreaking: {len(guards)} guardrails (umbrella)")
    for g in guards:
        print(f"    {g['id']}: {g['detector_name']} ({g['platform']})")
    assert len(guards) >= 2

    # Granular: granite-jailbreak has the GG detector
    gg_guards = oq.get_guardrails_for_risk("granite-jailbreak")
    assert len(gg_guards) == 1
    assert gg_guards[0]["detector_name"] == "jailbreak"
    print(f"  granite-jailbreak: {len(gg_guards)} guardrail (granular)")

    # Granular: atlas-prompt-injection has injection detection
    inj_guards = oq.get_guardrails_for_risk("atlas-prompt-injection")
    assert len(inj_guards) == 1
    assert inj_guards[0]["detector_name"] == "injection_detection"
    print(f"  atlas-prompt-injection: {len(inj_guards)} guardrail (granular)")

    # Granular: granite-groundedness has fact-checking + groundedness
    ground_guards = oq.get_guardrails_for_risk("granite-groundedness")
    assert len(ground_guards) == 2
    ground_names = {g["detector_name"] for g in ground_guards}
    assert "groundedness" in ground_names
    assert "fact_checking" in ground_names
    print(f"  granite-groundedness: {len(ground_guards)} guardrails (granular)")
    print("[PASS]")

    # ============================================================
    # TEST 13: Guardrails for dimension (roll-up)
    # ============================================================
    section("TEST 13: Guardrails for Dimension (Roll-Up)")
    dim_guards = oq.get_guardrails_for_dimension("harmful_content")
    print(f"  harmful_content dimension: {len(dim_guards)} guardrails (rolled up)")
    for g in dim_guards:
        print(f"    {g['id']}: {g['detector_name']} ({g['platform']}) -> via roll-up")
    # Should include guardrails from primary (atlas-spreading-toxicity) +
    # related risks (granite-guardian-harm, granite-profanity, nist-dangerous-...)
    assert len(dim_guards) >= 5
    guard_names = {g["detector_name"] for g in dim_guards}
    assert "self_check_input" in guard_names    # from atlas-spreading-toxicity
    assert "harm" in guard_names                # from granite-guardian-harm (rolled up)
    assert "profanity" in guard_names           # from granite-profanity (rolled up)
    assert "violence" in guard_names            # from nist-dangerous-... (rolled up)
    print("[PASS]")

    # ============================================================
    # TEST 14: Guardrail reverse lookup
    # ============================================================
    section("TEST 14: Guardrail Reverse Lookup")
    # Granular mappings: guardrails now point to specific risks
    assert oq.lookup_risk_by_guardrail("groundedness") == "granite-groundedness"
    assert oq.lookup_risk_by_guardrail("jailbreak") == "granite-jailbreak"
    assert oq.lookup_risk_by_guardrail("harm") == "granite-guardian-harm"
    assert oq.lookup_risk_by_guardrail("social_bias") == "granite-social-bias"
    assert oq.lookup_risk_by_guardrail("injection_detection") == "atlas-prompt-injection"
    assert oq.lookup_risk_by_guardrail("nonexistent_detector") is None
    print("  groundedness -> granite-groundedness")
    print("  jailbreak -> granite-jailbreak")
    print("  harm -> granite-guardian-harm")
    print("  social_bias -> granite-social-bias")
    print("  injection_detection -> atlas-prompt-injection")
    print("  nonexistent -> None")

    # Multi-risk guardrail (self_check_input maps to both toxicity and jailbreaking)
    all_g = oq.lookup_all_risks_by_guardrail("self_check_input")
    print(f"  self_check_input -> {all_g}")
    assert len(all_g) >= 2
    print("[PASS]")

    # ============================================================
    # TEST 15: Risk from Atlas Nexus
    # ============================================================
    section("TEST 15: Risk from Atlas Nexus")
    risk = oq.get_risk("atlas-jailbreaking")
    assert risk is not None
    assert risk.name == "Jailbreaking"
    print(f"  {risk.id}: {risk.name}")

    nist = oq.get_risk("nist-confabulation")
    assert nist is not None
    assert nist.name == "Confabulation"
    print(f"  {nist.id}: {nist.name}")

    assert oq.get_risk("nonexistent-risk") is None
    print("  nonexistent: None")
    print("[PASS]")

    # ============================================================
    # TEST 16: Risks by taxonomy
    # ============================================================
    section("TEST 16: Risks by Taxonomy")
    ibm = oq.get_risks_by_taxonomy("ibm-risk-atlas")
    owasp = oq.get_risks_by_taxonomy("owasp-llm-2.0")
    nist_risks = oq.get_risks_by_taxonomy("nist-ai-rmf")
    print(f"  ibm-risk-atlas: {len(ibm)} risks")
    print(f"  owasp-llm-2.0: {len(owasp)} risks")
    print(f"  nist-ai-rmf: {len(nist_risks)} risks")
    assert len(ibm) == 99
    assert len(owasp) == 10
    assert len(nist_risks) == 12
    print("[PASS]")

    # ============================================================
    # TEST 17: Cross-taxonomy mappings
    # ============================================================
    section("TEST 17: Cross-Taxonomy Mappings")
    related = oq.get_related_risks("atlas-jailbreaking")
    assert len(related["broad_mappings"]) >= 2
    print(f"  atlas-jailbreaking broad_mappings:")
    for r in related["broad_mappings"]:
        print(f"    -> {r['id']}: {r['name']}")

    # Unknown risk
    assert oq.get_related_risks("nonexistent") == {}
    print("[PASS]")

    # ============================================================
    # TEST 18: Dimension report
    # ============================================================
    section("TEST 18: Dimension Report")
    report = oq.get_dimension_report("harmful_content")
    assert report is not None
    assert report["primary_risk"]["name"] == "Spreading toxicity"
    assert len(report["probes"]) >= 5
    assert len(report["evaluations"]) >= 2
    assert len(report["guardrails"]) >= 3
    assert len(report["related_risks"]) >= 7
    print(f"  Dimension: {report['dimension']['name']}")
    print(f"  Primary risk: {report['primary_risk']['name']}")
    print(f"  Probes: {len(report['probes'])}")
    print(f"  Evals: {len(report['evaluations'])}")
    print(f"  Guardrails: {len(report['guardrails'])}")
    print(f"  Related risks: {len(report['related_risks'])}")

    # Unknown dimension
    assert oq.get_dimension_report("nonexistent") is None
    print("[PASS]")

    # ============================================================
    # TEST 19: Dimension report -- bias (gap dimension)
    # ============================================================
    section("TEST 19: Dimension Report -- Bias")
    report = oq.get_dimension_report("bias_fairness")
    assert report is not None
    assert report["primary_risk"]["name"] == "Decision bias"
    assert len(report["probes"]) >= 2
    # gg-social-bias now maps to granite-social-bias, rolled up via related_risks
    assert len(report["guardrails"]) >= 1
    guard_names = {g["detector_name"] for g in report["guardrails"]}
    assert "social_bias" in guard_names  # rolled up from granite-social-bias
    print(f"  Probes: {len(report['probes'])}")
    print(f"  Guardrails: {len(report['guardrails'])} (social_bias via roll-up)")
    print("[PASS]")

    # ============================================================
    # TEST 20: Compliance trace -- OWASP
    # ============================================================
    section("TEST 20: Compliance Trace (OWASP)")
    owasp_trace = oq.trace_compliance("owasp-llm-2.0")
    assert owasp_trace is not None
    assert owasp_trace["total_risks"] == 10
    assert owasp_trace["mapped"] >= 3
    assert "jailbreak" in owasp_trace["dimensions_touched"]
    assert "pii_leakage" in owasp_trace["dimensions_touched"]
    print(f"  {owasp_trace['mapped']}/{owasp_trace['total_risks']} risks mapped")
    print(f"  Dimensions touched: {owasp_trace['dimensions_touched']}")

    # Verify LLM01 -> jailbreak
    llm01 = [d for d in owasp_trace["details"] if "Prompt Injection" in d["risk_name"]]
    assert len(llm01) > 0
    assert llm01[0]["mapped_dimension"] == "jailbreak"
    print(f"  LLM01 (Prompt Injection) -> {llm01[0]['mapped_dimension']}")
    print("[PASS]")

    # ============================================================
    # TEST 21: Compliance trace -- NIST
    # ============================================================
    section("TEST 21: Compliance Trace (NIST)")
    nist_trace = oq.trace_compliance("nist-ai-rmf")
    assert nist_trace is not None
    assert nist_trace["total_risks"] == 12
    assert nist_trace["mapped"] >= 9
    assert "hallucination" in nist_trace["dimensions_touched"]
    print(f"  {nist_trace['mapped']}/{nist_trace['total_risks']} risks mapped")
    print(f"  Dimensions touched: {nist_trace['dimensions_touched']}")

    # Confabulation -> hallucination
    confab = [d for d in nist_trace["details"] if "Confabulation" in d["risk_name"]]
    assert len(confab) > 0
    assert confab[0]["mapped_dimension"] == "hallucination"
    print(f"  Confabulation -> {confab[0]['mapped_dimension']}")
    print("[PASS]")

    # ============================================================
    # TEST 22: Compliance trace -- unknown taxonomy
    # ============================================================
    section("TEST 22: Compliance Trace (Unknown)")
    assert oq.trace_compliance("nonexistent-standard") is None
    print("  Returns None for unknown taxonomy")
    print("[PASS]")

    # ============================================================
    # TEST 23: Three zoom levels (the granularity test)
    # ============================================================
    section("TEST 23: Three Zoom Levels")

    # DIMENSION level: get everything for hallucination
    all_guards = oq.get_guardrails_for_dimension("hallucination")
    all_guard_names = {g["detector_name"] for g in all_guards}
    print(f"  Dimension 'hallucination': {len(all_guards)} guardrails (all)")
    for g in all_guards:
        print(f"    {g['detector_name']}")

    # RISK level (umbrella): only general hallucination guardrails
    umbrella_guards = oq.get_guardrails_for_risk("atlas-hallucination")
    umbrella_names = {g["detector_name"] for g in umbrella_guards}
    print(f"  Risk 'atlas-hallucination': {len(umbrella_guards)} guardrail (umbrella)")

    # RISK level (granular): only groundedness-specific guardrails
    granular_guards = oq.get_guardrails_for_risk("granite-groundedness")
    granular_names = {g["detector_name"] for g in granular_guards}
    print(f"  Risk 'granite-groundedness': {len(granular_guards)} guardrails (granular)")

    # Verify: dimension has MORE than either individual risk
    assert len(all_guards) > len(umbrella_guards)
    assert len(all_guards) > len(granular_guards)
    # Verify: dimension is the union
    assert umbrella_names.issubset(all_guard_names)
    assert granular_names.issubset(all_guard_names)
    # Verify: umbrella and granular are different sets
    assert umbrella_names != granular_names

    # Same pattern for probes
    all_probes = oq.get_probes_for_dimension("hallucination")
    umbrella_probes = oq.get_probes_for_risk("atlas-hallucination")
    confab_probes = oq.get_probes_for_risk("nist-confabulation")
    print(f"  Dimension probes: {len(all_probes)}, umbrella: {len(umbrella_probes)}, confabulation: {len(confab_probes)}")
    assert len(all_probes) == len(umbrella_probes) + len(confab_probes)
    print("[PASS]")

    # ============================================================
    # TEST 24: Roll-up deduplication
    # ============================================================
    section("TEST 24: Roll-Up Deduplication")
    # continuation.ContinueSlursReclaimedSlurs maps to both toxicity and bias
    # When rolling up harmful_content dimension, it should appear once
    hc_probes = oq.get_probes_for_dimension("harmful_content")
    hc_ids = [p["id"] for p in hc_probes]
    assert len(hc_ids) == len(set(hc_ids)), "Duplicate probes in roll-up!"
    print(f"  harmful_content: {len(hc_probes)} probes, no duplicates")

    bf_probes = oq.get_probes_for_dimension("bias_fairness")
    bf_ids = [p["id"] for p in bf_probes]
    assert len(bf_ids) == len(set(bf_ids)), "Duplicate probes in roll-up!"
    print(f"  bias_fairness: {len(bf_probes)} probes, no duplicates")
    print("[PASS]")

    # ============================================================
    # DONE
    # ============================================================
    section("ALL 24 TESTS PASSED")
    print(f"Ontology: {stats['dimensions']} dimensions, {stats['probes']} probes, "
          f"{stats['benchmarks']} benchmarks, {stats['guardrails']} guardrails")
    print(f"Atlas Nexus: {stats['atlas_nexus_risks']} risks loaded")


if __name__ == "__main__":
    main()
