"""Deterministic evidence qualification engine for VATA Sentinel.

Enforces strict epistemic rules:
1. Only VERIFIED evidence can support a claim (SUPPORTED).
2. Unverified, failed, or tampered evidence NEVER produces SUPPORTED.
3. Verified refuting evidence or cryptographic/SIU proof of tampering yields CONTRADICTED.
4. Missing, failed, untested, or inconclusive evidence yields NOT_ESTABLISHED with explicit limitations.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vata_sentinel.models import (
    ClaimVerdict,
    EvidenceRecord,
    InvestigationClaim,
    QualifiedFinding,
    VerificationStatus,
)


class EvidenceQualificationEngine:
    """Qualifies investigation claims strictly from verified evidence records."""

    def qualify_all(
        self,
        claims: list[InvestigationClaim],
        evidence_records: list[EvidenceRecord],
    ) -> list[QualifiedFinding]:
        return [self.qualify_claim(c, evidence_records) for c in claims]

    def _matches_artifact(self, record: EvidenceRecord, expected_artifact: str | None) -> bool:
        if not expected_artifact:
            return True
        try:
            if Path(record.artifact_uri).name == Path(expected_artifact).name:
                return True
        except Exception:
            pass
        return expected_artifact in record.artifact_uri

    def qualify_claim(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        ctype = claim.claim_type
        if ctype == "authscan_finding":
            return self._qualify_authscan_finding(claim, evidence_records)
        if ctype == "report_integrity":
            return self._qualify_report_integrity(claim, evidence_records)
        if ctype == "traffic_attack":
            return self._qualify_traffic_attack(claim, evidence_records)
        if ctype == "canary_verification":
            return self._qualify_canary(claim, evidence_records)
        if ctype == "attribution":
            return self._qualify_attribution(claim, evidence_records)
        return self._qualify_generic(claim, evidence_records)

    def _qualify_authscan_finding(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        relevant_as = [
            e
            for e in evidence_records
            if e.kind in ("authscan_report", "authscan_live_scan")
            and self._matches_artifact(e, claim.expected_artifact)
        ]
        relevant_siu = [
            e
            for e in evidence_records
            if e.kind == "siu_report_verification"
            and self._matches_artifact(e, claim.expected_artifact)
        ]
        all_rel = relevant_as + relevant_siu
        if not relevant_as:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning="No AuthScan report or live scan evidence was collected for the target artifact.",
                limitations=["Missing AuthScan evidence; claim cannot be established."],
            )

        # Check if SIU proved the report tampered
        tampered = [e for e in all_rel if e.verification_status == VerificationStatus.TAMPERED]
        if tampered:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning="Associated AuthScan artifact was flagged as TAMPERED; tampered evidence cannot support a vulnerability claim.",
                limitations=["Artifact failed integrity/authenticity verification and was excluded from supporting evidence."],
            )

        # Require SIU cryptographic verification (VERIFIED) before AuthScan report can SUPPORT a claim
        siu_verified = [e for e in relevant_siu if e.verification_status == VerificationStatus.VERIFIED]
        if not siu_verified:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning="AuthScan report has not passed cryptographic integrity verification via MCP-SIU; unverified evidence cannot support a claim.",
                limitations=[
                    "Unverified AuthScan artifact cannot establish a SUPPORTED verdict.",
                    *[lim for e in all_rel for lim in e.limitations],
                ],
            )

        target_probe = claim.parameters.get("probe_name")
        as_rec = relevant_as[0]
        failed_probes = as_rec.details.get("failed_probes") or []
        findings = as_rec.details.get("findings") or []

        matched_probe = None
        if target_probe:
            for p in failed_probes:
                if p.get("name") == target_probe:
                    matched_probe = p
                    break
        elif failed_probes or findings:
            matched_probe = failed_probes[0] if failed_probes else findings[0]

        limitations = sorted({lim for e in all_rel for lim in e.limitations})
        if matched_probe:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning=(
                    f"Verified AuthScan report ({as_rec.evidence_id}) authenticated by MCP-SIU "
                    f"({siu_verified[0].evidence_id}) records FAIL on probe/finding "
                    f"{matched_probe.get('name') or matched_probe.get('id')!r}."
                ),
                limitations=limitations,
            )

        # If target probe was explicitly PASS in verified report, claim is CONTRADICTED
        if target_probe and as_rec.details.get("counts", {}).get("PASS", 0) > 0:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning=(
                    f"Verified AuthScan report ({as_rec.evidence_id}) authenticated by MCP-SIU "
                    f"({siu_verified[0].evidence_id}) recorded no FAIL for probe {target_probe!r}."
                ),
                limitations=limitations,
            )

        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[e.evidence_id for e in all_rel],
            provenance=[e.to_provenance() for e in all_rel],
            reasoning="Verified AuthScan report did not conclusively observe the claimed condition.",
            limitations=limitations or ["Target condition was not observed in verified probes."],
        )

    def _qualify_report_integrity(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        """Qualify a claim asserting that a specific AuthScan report is authentic/untampered."""
        relevant = [
            e
            for e in evidence_records
            if e.kind in ("siu_report_verification", "authscan_report")
            and self._matches_artifact(e, claim.expected_artifact)
        ]
        siu_recs = [e for e in relevant if e.kind == "siu_report_verification"]
        if not siu_recs:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[e.evidence_id for e in relevant],
                provenance=[e.to_provenance() for e in relevant],
                reasoning="No MCP-SIU report verification evidence was collected for this artifact.",
                limitations=["Report authenticity cannot be established without MCP-SIU verification."],
            )

        siu = siu_recs[0]
        limitations = sorted({lim for e in relevant for lim in e.limitations})
        if siu.verification_status == VerificationStatus.TAMPERED:
            flags = [f.get("id") for f in (siu.details.get("local_flags") or [])]
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[e.evidence_id for e in relevant],
                provenance=[e.to_provenance() for e in relevant],
                reasoning=(
                    f"Claim that report is authentic/untampered is CONTRADICTED by MCP-SIU "
                    f"({siu.evidence_id}): verdict=COMPROMISED, flags={flags}."
                ),
                limitations=limitations,
            )
        if siu.verification_status == VerificationStatus.VERIFIED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[e.evidence_id for e in relevant],
                provenance=[e.to_provenance() for e in relevant],
                reasoning=f"MCP-SIU verification ({siu.evidence_id}) confirmed report integrity and Ed25519 signature.",
                limitations=limitations,
            )
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[e.evidence_id for e in relevant],
            provenance=[e.to_provenance() for e in relevant],
            reasoning=f"MCP-SIU verification ({siu.evidence_id}) returned {siu.details.get('effective_verdict')}; authenticity is not established.",
            limitations=limitations or ["Report signature or verification state was inconclusive."],
        )

    def _qualify_traffic_attack(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        relevant = [
            e
            for e in evidence_records
            if e.kind == "siu_traffic_analysis"
            and self._matches_artifact(e, claim.expected_artifact)
        ]
        if not relevant:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[],
                provenance=[],
                reasoning="No MCP-SIU traffic analysis evidence was collected.",
                limitations=["Missing traffic log telemetry."],
            )
        rec = relevant[0]
        if rec.verification_status != VerificationStatus.VERIFIED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"Traffic analysis ({rec.evidence_id}) did not reach VERIFIED status ({rec.verification_status.value}).",
                limitations=list(rec.limitations) or ["Traffic analysis was failed or indeterminate."],
            )
        verdict = rec.details.get("verdict")
        if verdict in ("ATTACK_PATTERN_OBSERVED", "PROBED"):
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"Verified mcp-siu-traffic analysis ({rec.evidence_id}) observed verdict={verdict}.",
                limitations=list(rec.limitations),
            )
        if verdict == "CLEAN":
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"Verified mcp-siu-traffic analysis ({rec.evidence_id}) returned CLEAN with no attack pattern.",
                limitations=list(rec.limitations),
            )
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[rec.evidence_id],
            provenance=[rec.to_provenance()],
            reasoning=f"Traffic verdict {verdict!r} is inconclusive.",
            limitations=list(rec.limitations),
        )

    def _qualify_canary(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        relevant = [
            e
            for e in evidence_records
            if e.kind == "siu_canary_verification"
            and self._matches_artifact(e, claim.expected_artifact)
        ]
        if not relevant:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[],
                provenance=[],
                reasoning="No canary verification evidence was collected.",
                limitations=["Missing canary token or public key verification."],
            )
        rec = relevant[0]
        if rec.verification_status == VerificationStatus.VERIFIED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"Verified mcp-siu-canary check ({rec.evidence_id}) confirmed {rec.details.get('verdict')}.",
                limitations=list(rec.limitations),
            )
        if rec.verification_status == VerificationStatus.TAMPERED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"Canary verification ({rec.evidence_id}) rejected token: {rec.details.get('verdict')}.",
                limitations=list(rec.limitations),
            )
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[rec.evidence_id],
            provenance=[rec.to_provenance()],
            reasoning=f"Canary verification ({rec.evidence_id}) failed to complete.",
            limitations=list(rec.limitations),
        )

    def _qualify_attribution(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        """Attribution or data-exfiltration claims without direct verified telemetry stay NOT_ESTABLISHED."""
        relevant = [
            e
            for e in evidence_records
            if self._matches_artifact(e, claim.expected_artifact)
            and e.verification_status == VerificationStatus.VERIFIED
        ]
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[e.evidence_id for e in relevant],
            provenance=[e.to_provenance() for e in relevant],
            reasoning=(
                "Available verified evidence (AuthScan/SIU traffic/canary) does not establish "
                "external actor identity or downstream data exfiltration."
            ),
            limitations=[
                "No endpoint/DLP/egress payload logs or verified identity telemetry were provided.",
                "MCP-SIU traffic and canary artifacts intentionally do not establish operator attribution.",
            ],
        )

    def _qualify_generic(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        """Generic evaluator supporting explicit 'supports' / 'contradicts' signals on verified records."""
        relevant = [
            e
            for e in evidence_records
            if self._matches_artifact(e, claim.expected_artifact)
        ]
        verified = [e for e in relevant if e.verification_status == VerificationStatus.VERIFIED]
        contradicting = [
            e for e in verified if e.details.get("contradicts_claim_id") == claim.claim_id
        ]
        supporting = [
            e for e in verified if e.details.get("supports_claim_id") == claim.claim_id
        ]
        if contradicting:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[e.evidence_id for e in contradicting + supporting],
                provenance=[e.to_provenance() for e in contradicting + supporting],
                reasoning=f"Verified evidence {[e.evidence_id for e in contradicting]} directly contradicts the claim.",
                limitations=sorted({lim for e in relevant for lim in e.limitations}),
            )
        if supporting:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[e.evidence_id for e in supporting],
                provenance=[e.to_provenance() for e in supporting],
                reasoning=f"Verified evidence {[e.evidence_id for e in supporting]} supports the claim.",
                limitations=sorted({lim for e in relevant for lim in e.limitations}),
            )
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[e.evidence_id for e in relevant],
            provenance=[e.to_provenance() for e in relevant],
            reasoning="No verified evidence establishes or contradicts this claim.",
            limitations=["Insufficient verified evidence."],
        )
