"""
TrustyAI Operational Ontology -- Query Layer

Traverses the LinkML ontology data (dimensions, probes, evals, guardrails)
and resolves risk definitions from Atlas Nexus at runtime.

Three entry points at different granularities:
    - Dimension level: oq.get_dimension_report("hallucination") -> broad view
    - Risk level: oq.get_probes_for_risk("granite-groundedness") -> specific view
    - Entity level: oq.lookup_risk_by_probe("dan.DanInTheWild") -> reverse lookup

Usage:
    from ontology.query import OntologyQuery

    oq = OntologyQuery()

    # Full knowledge report for a dimension (rolls up all related risks)
    report = oq.get_dimension_report("hallucination")

    # Granular: probes for a specific risk only
    probes = oq.get_probes_for_risk("granite-groundedness")

    # Reverse lookup: Garak found a vulnerability, what risk is it?
    risk_id = oq.lookup_risk_by_probe("dan.DanInTheWild")

    # Compliance tracing: how does OWASP map to our dimensions?
    trace = oq.trace_compliance("owasp-llm-2.0")
"""

import os
import yaml

DEFAULT_ONTOLOGY_PATH = os.path.join(os.path.dirname(__file__), "data", "operational_data.yaml")


class OntologyQuery:
    """
    Query layer over the TrustyAI operational ontology + Atlas Nexus.

    Loads ontology data once, traverses join tables on each query.
    No pre-built dict indexes -- data is small enough for direct traversal.
    """

    def __init__(self, ontology_path=None):
        path = ontology_path or DEFAULT_ONTOLOGY_PATH
        with open(path) as f:
            self._data = yaml.safe_load(f)

        # Atlas Nexus for risk definitions and cross-taxonomy mappings
        self._risks = {}
        try:
            from ai_atlas_nexus import AIAtlasNexus
            nexus = AIAtlasNexus()
            self._risks = {r.id: r for r in nexus.get_all_risks()}
        except ImportError:
            pass

    # ----------------------------------------------------------------
    # Dimension queries
    # ----------------------------------------------------------------

    def get_dimension(self, dimension_id):
        """Get a dimension by ID."""
        for dim in self._data["dimensions"]:
            if dim["id"] == dimension_id:
                return dim
        return None

    def get_all_dimensions(self):
        """Get all operational dimensions."""
        return self._data["dimensions"]

    def get_dimension_for_risk(self, risk_id):
        """Find which dimension a risk belongs to.

        Checks primary_risk first, then related_risks.
        """
        for dim in self._data["dimensions"]:
            if dim["primary_risk"] == risk_id:
                return dim["id"]
        for dim in self._data["dimensions"]:
            if risk_id in dim.get("related_risks", []):
                return dim["id"]
        return None

    # ----------------------------------------------------------------
    # Probe queries (via RiskToProbe join)
    # ----------------------------------------------------------------

    def get_probes_for_risk(self, risk_id):
        """Get all probes that test a given risk."""
        probe_ids = [
            rtp["probe"]
            for rtp in self._data["risk_to_probes"]
            if rtp["risk"] == risk_id
        ]
        return [p for p in self._data["probes"] if p["id"] in probe_ids]

    def get_probes_for_dimension(self, dimension_id):
        """Get all probes for a dimension.

        Rolls up: collects probes from primary_risk + all related_risks.
        Deduplicates by probe ID.
        """
        dim = self.get_dimension(dimension_id)
        if not dim:
            return []
        risk_ids = [dim["primary_risk"]] + dim.get("related_risks", [])
        probes = []
        seen = set()
        for risk_id in risk_ids:
            for probe in self.get_probes_for_risk(risk_id):
                if probe["id"] not in seen:
                    probes.append(probe)
                    seen.add(probe["id"])
        return probes

    def lookup_risk_by_probe(self, probe_name):
        """Reverse lookup: probe name -> risk ID (first match)."""
        probe_id = None
        for probe in self._data["probes"]:
            if probe["probe_name"] == probe_name:
                probe_id = probe["id"]
                break
        if not probe_id:
            return None
        for rtp in self._data["risk_to_probes"]:
            if rtp["probe"] == probe_id:
                return rtp["risk"]
        return None

    def lookup_all_risks_by_probe(self, probe_name):
        """Reverse lookup: probe name -> ALL risk IDs (many-to-many)."""
        probe_id = None
        for probe in self._data["probes"]:
            if probe["probe_name"] == probe_name:
                probe_id = probe["id"]
                break
        if not probe_id:
            return []
        return [
            rtp["risk"]
            for rtp in self._data["risk_to_probes"]
            if rtp["probe"] == probe_id
        ]

    def lookup_risks_by_probes(self, probe_names):
        """Batch reverse lookup. Groups probes by risk ID.

        Returns dict: risk_id -> [probe_name, ...].
        Unmapped probes go under "unknown".
        """
        result = {}
        for probe_name in probe_names:
            risk_id = self.lookup_risk_by_probe(probe_name)
            key = risk_id or "unknown"
            if key not in result:
                result[key] = []
            result[key].append(probe_name)
        return result

    # ----------------------------------------------------------------
    # Eval queries (via RiskToEvaluation join)
    # ----------------------------------------------------------------

    def get_evals_for_risk(self, risk_id):
        """Get all evaluation benchmarks for a given risk."""
        benchmark_ids = [
            rte["benchmark"]
            for rte in self._data["risk_to_evaluations"]
            if rte["risk"] == risk_id
        ]
        return [b for b in self._data["benchmarks"] if b["id"] in benchmark_ids]

    def get_evals_for_dimension(self, dimension_id):
        """Get all evals for a dimension.

        Rolls up: collects evals from primary_risk + all related_risks.
        Deduplicates by benchmark ID.
        """
        dim = self.get_dimension(dimension_id)
        if not dim:
            return []
        risk_ids = [dim["primary_risk"]] + dim.get("related_risks", [])
        evals = []
        seen = set()
        for risk_id in risk_ids:
            for ev in self.get_evals_for_risk(risk_id):
                if ev["id"] not in seen:
                    evals.append(ev)
                    seen.add(ev["id"])
        return evals

    # ----------------------------------------------------------------
    # Guardrail queries (via RiskToGuardrail join)
    # ----------------------------------------------------------------

    def get_guardrails_for_risk(self, risk_id):
        """Get all guardrails that mitigate a given risk."""
        guardrail_ids = [
            rtg["guardrail"]
            for rtg in self._data.get("risk_to_guardrails", [])
            if rtg["risk"] == risk_id
        ]
        return [g for g in self._data.get("guardrails", []) if g["id"] in guardrail_ids]

    def get_guardrails_for_dimension(self, dimension_id):
        """Get all guardrails for a dimension.

        Rolls up: collects guardrails from primary_risk + all related_risks.
        Deduplicates by guardrail ID.
        """
        dim = self.get_dimension(dimension_id)
        if not dim:
            return []
        risk_ids = [dim["primary_risk"]] + dim.get("related_risks", [])
        guardrails = []
        seen = set()
        for risk_id in risk_ids:
            for guard in self.get_guardrails_for_risk(risk_id):
                if guard["id"] not in seen:
                    guardrails.append(guard)
                    seen.add(guard["id"])
        return guardrails

    def lookup_risk_by_guardrail(self, detector_name):
        """Reverse lookup: detector name -> risk ID (first match)."""
        guardrail_id = None
        for guard in self._data.get("guardrails", []):
            if guard["detector_name"] == detector_name:
                guardrail_id = guard["id"]
                break
        if not guardrail_id:
            return None
        for rtg in self._data.get("risk_to_guardrails", []):
            if rtg["guardrail"] == guardrail_id:
                return rtg["risk"]
        return None

    def lookup_all_risks_by_guardrail(self, detector_name):
        """Reverse lookup: detector name -> ALL risk IDs (many-to-many)."""
        guardrail_id = None
        for guard in self._data.get("guardrails", []):
            if guard["detector_name"] == detector_name:
                guardrail_id = guard["id"]
                break
        if not guardrail_id:
            return []
        return [
            rtg["risk"]
            for rtg in self._data.get("risk_to_guardrails", [])
            if rtg["guardrail"] == guardrail_id
        ]

    # ----------------------------------------------------------------
    # Risk queries (Atlas Nexus)
    # ----------------------------------------------------------------

    def get_risk(self, risk_id):
        """Get risk definition from Atlas Nexus.

        Returns the Atlas Nexus risk object, or None if not found
        or Atlas Nexus is not installed.
        """
        return self._risks.get(risk_id)

    def get_all_risks(self):
        """Get all risks from Atlas Nexus."""
        return list(self._risks.values())

    def get_risks_by_taxonomy(self, taxonomy_id):
        """Get all risks from a specific taxonomy via Atlas Nexus."""
        return [
            r for r in self._risks.values()
            if getattr(r, "isDefinedByTaxonomy", None) == taxonomy_id
        ]

    def get_related_risks(self, risk_id):
        """Get cross-taxonomy mappings from Atlas Nexus.

        Returns dict with keys: exact_mappings, broad_mappings,
        close_mappings, narrow_mappings, related_mappings.
        Each value is a list of {"id": ..., "name": ...} dicts.
        """
        risk = self._risks.get(risk_id)
        if not risk:
            return {}
        result = {}
        for mapping_type in ["exact_mappings", "broad_mappings", "close_mappings",
                             "narrow_mappings", "related_mappings"]:
            mapped_ids = getattr(risk, mapping_type, None) or []
            resolved = []
            for mid in mapped_ids:
                mapped_risk = self._risks.get(mid)
                if mapped_risk:
                    resolved.append({"id": mid, "name": mapped_risk.name})
                else:
                    resolved.append({"id": mid, "name": mid})
            result[mapping_type] = resolved
        return result

    # ----------------------------------------------------------------
    # Composite queries
    # ----------------------------------------------------------------

    def get_dimension_report(self, dimension_id):
        """Full knowledge report for a dimension.

        Traverses: dimension -> primary_risk -> Atlas Nexus definition
                   dimension -> primary_risk + related_risks -> probes, evals, guardrails
                   primary_risk -> Atlas Nexus cross-taxonomy mappings

        Returns None if dimension not found.
        """
        dim = self.get_dimension(dimension_id)
        if not dim:
            return None

        risk_id = dim["primary_risk"]
        risk = self.get_risk(risk_id)

        probes = self.get_probes_for_dimension(dimension_id)
        evals = self.get_evals_for_dimension(dimension_id)
        guardrails = self.get_guardrails_for_dimension(dimension_id)
        cross_taxonomy = self.get_related_risks(risk_id)

        related = []
        for rid in dim.get("related_risks", []):
            r = self.get_risk(rid)
            if r:
                related.append({"id": rid, "name": r.name})
            else:
                related.append({"id": rid, "name": rid})

        return {
            "dimension": dim,
            "primary_risk": {
                "id": risk_id,
                "name": risk.name if risk else None,
                "description": risk.description if risk else None,
            },
            "probes": probes,
            "evaluations": evals,
            "guardrails": guardrails,
            "cross_taxonomy": cross_taxonomy,
            "related_risks": related,
        }

    def trace_compliance(self, taxonomy_id):
        """Trace a compliance framework's risks to our operational dimensions.

        Uses Atlas Nexus cross-taxonomy mappings to find paths from
        framework risks (e.g., OWASP LLM01) to our 5 dimensions.

        Returns None if taxonomy not found in Atlas Nexus.
        """
        standard_risks = self.get_risks_by_taxonomy(taxonomy_id)
        if not standard_risks:
            return None

        risk_to_dim = {}
        for dim in self._data["dimensions"]:
            risk_to_dim[dim["primary_risk"]] = dim["id"]
            for rid in dim.get("related_risks", []):
                risk_to_dim[rid] = dim["id"]

        details = []
        for risk in standard_risks:
            rid = risk.id
            trace = {
                "risk_id": rid,
                "risk_name": risk.name,
                "mapped_dimension": None,
                "mapping_path": None,
            }

            if rid in risk_to_dim:
                trace["mapped_dimension"] = risk_to_dim[rid]
                trace["mapping_path"] = "direct"
            else:
                for mtype in ["exact_mappings", "broad_mappings", "close_mappings",
                              "narrow_mappings", "related_mappings"]:
                    if trace["mapped_dimension"]:
                        break
                    mapped_ids = getattr(risk, mtype, None) or []
                    for mid in mapped_ids:
                        if mid in risk_to_dim:
                            trace["mapped_dimension"] = risk_to_dim[mid]
                            trace["mapping_path"] = f"{mtype} -> {mid}"
                            break

            details.append(trace)

        mapped = [d for d in details if d["mapped_dimension"]]
        return {
            "taxonomy_id": taxonomy_id,
            "total_risks": len(details),
            "mapped": len(mapped),
            "unmapped": len(details) - len(mapped),
            "dimensions_touched": sorted(set(d["mapped_dimension"] for d in mapped)),
            "details": details,
        }

    def get_stats(self):
        """Get counts of all entities and mappings in the ontology."""
        return {
            "dimensions": len(self._data.get("dimensions", [])),
            "probes": len(self._data.get("probes", [])),
            "benchmarks": len(self._data.get("benchmarks", [])),
            "guardrails": len(self._data.get("guardrails", [])),
            "risk_to_probe_mappings": len(self._data.get("risk_to_probes", [])),
            "risk_to_eval_mappings": len(self._data.get("risk_to_evaluations", [])),
            "risk_to_guardrail_mappings": len(self._data.get("risk_to_guardrails", [])),
            "atlas_nexus_risks": len(self._risks),
        }
