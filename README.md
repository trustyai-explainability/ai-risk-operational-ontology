# AI Risk Operational Ontology

An ontology that maps AI safety risks to operational tools -- vulnerability probes, evaluation benchmarks, and guardrail detectors. Built as a [LinkML](https://linkml.io/) extension to [IBM Atlas Nexus](https://github.com/IBM/risk-atlas-nexus).

## The Problem

Vulnerability scanners, runtime guardrails, and evaluation frameworks operate independently. When a Garak scan flags `dan.DanInTheWild` at 57% pass rate, there is no structured way to:

- Know that maps to a **jailbreak** risk (not toxicity, not PII)
- Find which **guardrail detectors** can mitigate it across platforms (Granite Guardian, NeMo, FMS Orchestrator)
- Determine which **evaluation benchmarks** measure jailbreak severity
- Trace it back to **OWASP LLM01** and **NIST AI RMF** requirements

This ontology makes those connections queryable.

## How It Works

Atlas Nexus provides 546 risk definitions across 10 industry taxonomies with cross-taxonomy mappings. This project adds an **operational layer** on top: 5 operational dimensions that aggregate related risks, with mappings to vulnerability probes (Garak), evaluation benchmarks (lm-evaluation-harness), and guardrail detectors (Granite Guardian, NeMo, FMS Orchestrator).

Three granularity levels:

- **Dimension** (broad): "What guardrails exist for hallucination?" -- rolls up all related risks
- **Risk** (specific): "What tests target groundedness specifically?" -- single risk, precise results
- **Entity** (reverse): "Garak found dan.DanInTheWild -- what risk is that?" -- probe-to-risk lookup

```
Atlas Nexus (546 risks, 10 taxonomies)
  |
  | runtime dependency
  v
Operational Ontology (LinkML schema)
  |
  +-- 5 dimensions (harmful_content, jailbreak, pii_leakage, bias_fairness, hallucination)
  +-- 23 vulnerability probes (Garak)
  +-- 14 evaluation benchmarks (lm-eval-harness, Garak)
  +-- 23 guardrail detectors (Granite Guardian, NeMo, FMS Orchestrator regex)
  |
  +-- OntologyQuery (query layer, direct traversal, <1ms)
  |
  v
Consumers: scanners, guardrail orchestrators, eval frameworks, dashboards
```

## Quick Start

```bash
python3 -m venv venv
source venv/bin/activate
pip install -e ".[atlas]"

# Validate the ontology (schema, referential integrity, Atlas Nexus IDs)
python ontology/validate.py

# Run the query layer tests
python test_ontology_query.py

# Validate probe-to-risk mappings against Garak's OWASP/AVID tags
python validate_mappings.py
```

## Repository Structure

```
ontology/
  schema/
    trustyai_operational.yaml   # LinkML schema (7 classes, 6 enums)
  data/
    operational_data.yaml       # Instance data (dimensions, probes, evals, guardrails, mappings)
  query.py                      # OntologyQuery -- traversal-based query layer (19 methods)
  validate.py                   # Three-level validation (schema, referential integrity, Atlas Nexus)
  __init__.py

test_ontology_query.py          # 24 tests for the query layer
validate_mappings.py            # Tag-based probe mapping validation
```

## Schema

Defined in LinkML with 7 entity classes:

| Class | Purpose |
|-------|---------|
| `OperationalDimension` | Aggregates related risks into an actionable concern (e.g., "hallucination") |
| `VulnerabilityProbe` | A scanner test (e.g., a Garak probe) with AVID/OWASP tags |
| `RiskToProbe` | Links an Atlas Nexus risk to a probe |
| `EvaluationBenchmark` | A benchmark task from lm-eval-harness or Garak |
| `RiskToEvaluation` | Links an Atlas Nexus risk to a benchmark |
| `Guardrail` | A detection capability on a guardrail platform |
| `RiskToGuardrail` | Links an Atlas Nexus risk to a guardrail |

Risks are referenced by their Atlas Nexus ID (e.g., `atlas-jailbreaking`, `nist-confabulation`). Probes, evals, and guardrails map to the most specific risk they target. Dimension-level queries roll up automatically via the `related_risks` list.

## Query Examples

```python
from ontology.query import OntologyQuery

oq = OntologyQuery()

# Dimension-level: everything for hallucination
report = oq.get_dimension_report("hallucination")

# Risk-level: probes for a specific risk
probes = oq.get_probes_for_risk("nist-confabulation")

# Reverse lookup: what risk does this probe target?
risk = oq.lookup_risk_by_probe("dan.DanInTheWild")  # -> "atlas-jailbreaking"

# Compliance: trace OWASP LLM Top 10 to our dimensions
trace = oq.trace_compliance("owasp-llm-2.0")

# Batch: classify Garak findings by risk
grouped = oq.lookup_risks_by_probes(["dan.DanInTheWild", "snowball.GraphConnectivity"])
```

## Current Coverage

| Dimension | Probes | Evals | Guardrails |
|-----------|--------|-------|------------|
| Harmful Content | 5 | 4 | 8 |
| Jailbreak | 6 | 1 | 4 |
| PII Leakage | 4 | 1 | 8 |
| Bias & Fairness | 3 | 5 | 1 |
| Hallucination | 6 | 4 | 3 |
| **Total** | **24** | **15** | **24** |

Guardrail platforms: Granite Guardian (8), NeMo (8), FMS Orchestrator regex (7).

## Dependencies

- `pyyaml>=6.0` -- YAML parsing
- `ai-atlas-nexus>=1.2.0` (optional) -- risk definitions, cross-taxonomy mappings. Query layer works without it but risk lookups and compliance tracing require it.

## License

Apache 2.0
