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


DECLARED_OBSERVED_CLAIM_TYPE = "declared_observed_consistency"


def _same_declared_value(observed: Any, declared: Any) -> bool:
    """Strict comparison: JSON true/false never equals 1/0, and types must match."""
    if isinstance(observed, bool) != isinstance(declared, bool):
        return False
    if type(observed) is not type(declared) and not (
        isinstance(observed, (int, float)) and isinstance(declared, (int, float))
        and not isinstance(observed, bool) and not isinstance(declared, bool)
    ):
        return False
    if isinstance(observed, dict) and isinstance(declared, dict):
        return observed.keys() == declared.keys() and all(
            _same_declared_value(observed[k], declared[k]) for k in observed
        )
    if isinstance(observed, list) and isinstance(declared, list):
        return len(observed) == len(declared) and all(
            _same_declared_value(a, b) for a, b in zip(observed, declared)
        )
    return bool(observed == declared)


class EvidenceQualificationEngine:
    """Qualifies investigation claims strictly from verified evidence records."""

    def qualify_all(
        self,
        claims: list[InvestigationClaim],
        evidence_records: list[EvidenceRecord],
    ) -> list[QualifiedFinding]:
        return [self.qualify_claim(c, evidence_records) for c in claims]

    # ------------------------------------------------------------------
    # Artifact identity / association (never by bare filename alone)
    # ------------------------------------------------------------------
    @staticmethod
    def _is_url(value: str) -> bool:
        return value.startswith(("http://", "https://"))

    @classmethod
    def _canonical_uri(cls, uri: str) -> str:
        """Full normalized provenance identifier: URL as-is, otherwise resolved absolute path."""
        if not uri:
            return ""
        if cls._is_url(uri):
            return uri.rstrip("/")
        try:
            return str(Path(uri).expanduser().resolve())
        except Exception:
            return uri

    @staticmethod
    def _looks_like_sha256(value: str) -> bool:
        v = value.lower()
        if v.startswith("sha256:"):
            v = v[len("sha256:"):]
        return len(v) == 64 and all(c in "0123456789abcdef" for c in v)

    @staticmethod
    def _norm_sha(value: str) -> str:
        v = value.lower()
        return v[len("sha256:"):] if v.startswith("sha256:") else v

    @classmethod
    def _record_digests(cls, record: EvidenceRecord) -> set[str]:
        digests = set()
        if record.sha256:
            digests.add(cls._norm_sha(str(record.sha256)))
        rh = record.details.get("report_hash") if isinstance(record.details, dict) else None
        if isinstance(rh, str) and rh:
            digests.add(cls._norm_sha(rh))
        return digests

    @classmethod
    def _same_artifact(cls, a: EvidenceRecord, b: EvidenceRecord) -> bool:
        """Two evidence records describe the same artifact iff canonical provenance AND raw SHA-256 agree."""
        if cls._canonical_uri(a.artifact_uri) != cls._canonical_uri(b.artifact_uri):
            return False
        return bool(a.sha256) and a.sha256 == b.sha256

    def _expected_matches_record(self, record: EvidenceRecord, expected: str) -> bool | None:
        """Strong-identifier match. Returns None when `expected` is a bare filename (weak identifier)."""
        if expected == record.evidence_id:
            return True
        if self._looks_like_sha256(expected):
            return self._norm_sha(expected) in self._record_digests(record)
        if self._is_url(expected):
            return self._canonical_uri(record.artifact_uri) == self._canonical_uri(expected)
        exp_path = Path(expected)
        if exp_path.is_absolute():
            return self._canonical_uri(record.artifact_uri) == self._canonical_uri(expected)
        if len(exp_path.parts) > 1:
            # Relative path with directory components: require a full trailing-component match.
            rec_parts = Path(self._canonical_uri(record.artifact_uri)).parts
            exp_parts = tuple(part for part in exp_path.parts if part != ".")
            return len(rec_parts) >= len(exp_parts) and tuple(rec_parts[-len(exp_parts):]) == exp_parts
        return None  # bare filename

    def _select_for_claim(
        self,
        claim: InvestigationClaim,
        candidates: list[EvidenceRecord],
        evidence_records: list[EvidenceRecord],
    ) -> tuple[list[EvidenceRecord], list[str]]:
        """Select candidate records for a claim using strong identifiers.

        A bare filename in ``expected_artifact`` is accepted ONLY when it is unambiguous across all
        collected evidence (every record carrying that filename refers to one canonical artifact).
        If two different artifacts share the filename (e.g. dir_a/report.json and dir_b/report.json),
        nothing is associated and an explicit ambiguity limitation is returned (fail closed).
        """
        expected = claim.expected_artifact
        if not expected:
            return list(candidates), []

        # Evidence-ID or digest references are strong identifiers for the whole selection,
        # even though they contain no path separator.
        known_ids = {r.evidence_id for r in evidence_records}
        if expected in known_ids:
            anchor = next(r for r in evidence_records if r.evidence_id == expected)
            return [r for r in candidates if r is anchor or self._same_artifact(r, anchor)], []
        if self._looks_like_sha256(expected):
            digest = self._norm_sha(expected)
            by_digest = [r for r in candidates if digest in self._record_digests(r)]
            anchors = [r for r in evidence_records if digest in self._record_digests(r)]
            identities = {self._canonical_uri(r.artifact_uri) for r in anchors}
            if len(identities) > 1:
                return [], [
                    f"expected_artifact digest {expected!r} matches {len(identities)} distinct artifact "
                    "locations; reference the artifact by full path or evidence ID."
                ]
            extra = [r for r in candidates if r not in by_digest and any(self._same_artifact(r, a) for a in anchors)]
            return by_digest + extra, []

        strong: list[EvidenceRecord] = []
        weak_possible = False
        for rec in candidates:
            m = self._expected_matches_record(rec, expected)
            if m is None:
                weak_possible = True
            elif m:
                strong.append(rec)
        if not weak_possible:
            return strong, []

        # Bare filename: check ambiguity across ALL evidence records.
        identities = {
            self._canonical_uri(r.artifact_uri)
            for r in evidence_records
            if Path(r.artifact_uri).name == Path(expected).name
        }
        if len(identities) > 1:
            return [], [
                f"expected_artifact {expected!r} is a bare filename shared by {len(identities)} distinct "
                "artifacts; refusing filename-only association. Reference the artifact by full path, "
                "SHA-256, or evidence ID."
            ]
        matched = [r for r in candidates if Path(r.artifact_uri).name == Path(expected).name]
        return matched, []

    def _ambiguous_finding(
        self,
        claim: InvestigationClaim,
        notes: list[str],
    ) -> QualifiedFinding:
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[],
            provenance=[],
            reasoning="Claim references an artifact by an ambiguous filename; evidence could not be uniquely associated.",
            limitations=list(notes),
        )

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
        if ctype == "automated_config_url_retrieval":
            return self._qualify_automated_config_url_retrieval(claim, evidence_records)
        if ctype == "d1_token_cryptographic_validity":
            return self._qualify_d1_token_cryptographic_validity(claim, evidence_records)
        if ctype == "attribution":
            return self._qualify_attribution(claim, evidence_records)
        if ctype == DECLARED_OBSERVED_CLAIM_TYPE:
            return self._qualify_declared_observed(claim, evidence_records)
        return self._qualify_generic(claim, evidence_records)

    def _qualify_authscan_finding(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        as_candidates = [e for e in evidence_records if e.kind in ("authscan_report", "authscan_live_scan")]
        siu_candidates = [e for e in evidence_records if e.kind == "siu_report_verification"]
        relevant_as, ambig_notes = self._select_for_claim(claim, as_candidates, evidence_records)
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
        if relevant_as:
            # Associate MCP-SIU verification records with the AuthScan artifact by canonical
            # provenance path AND raw artifact SHA-256, never by filename.
            relevant_siu = [
                s for s in siu_candidates if any(self._same_artifact(s, a) for a in relevant_as)
            ]
        else:
            relevant_siu, siu_notes = self._select_for_claim(claim, siu_candidates, evidence_records)
            if siu_notes:
                return self._ambiguous_finding(claim, siu_notes)
        distinct_artifacts = {self._canonical_uri(e.artifact_uri) for e in relevant_as}
        if len(distinct_artifacts) > 1:
            return self._ambiguous_finding(
                claim,
                [
                    f"Claim matches {len(distinct_artifacts)} distinct AuthScan artifacts; refusing to "
                    "combine evidence across artifacts. Reference one artifact by full path, SHA-256, or evidence ID."
                ],
            )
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

        # CONTRADICTED for a specific probe requires DIRECT evidence that THIS probe passed:
        # an explicit probe record for the requested probe/check with status == "PASS".
        # Aggregate PASS counts elsewhere in the report are never used to infer this.
        if target_probe:
            probe_results = as_rec.details.get("probe_results")
            probe_results = probe_results if isinstance(probe_results, list) else []
            requested = [
                p
                for p in probe_results
                if isinstance(p, dict)
                and (p.get("name") == target_probe or str(p.get("probe_id")) == str(target_probe))
            ]
            statuses = sorted({str(p.get("status", "")).upper() for p in requested})
            if requested and statuses == ["PASS"]:
                return QualifiedFinding(
                    claim_id=claim.claim_id,
                    claim=claim.claim,
                    verdict=ClaimVerdict.CONTRADICTED,
                    evidence_ids=[e.evidence_id for e in all_rel],
                    provenance=[e.to_provenance() for e in all_rel],
                    reasoning=(
                        f"Verified AuthScan report ({as_rec.evidence_id}) authenticated by MCP-SIU "
                        f"({siu_verified[0].evidence_id}) records probe {target_probe!r} with status PASS."
                    ),
                    limitations=limitations,
                )
            if not requested:
                not_tested = as_rec.details.get("not_tested") or []
                where = (
                    "listed in not_tested"
                    if any(str(x) == str(target_probe) for x in not_tested)
                    else "absent from the report's probe records"
                )
                observed = f"Requested probe {target_probe!r} was {where}"
            else:
                observed = f"Requested probe {target_probe!r} was recorded with status {statuses}"
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[e.evidence_id for e in all_rel],
                provenance=[e.to_provenance() for e in all_rel],
                reasoning=(
                    f"Verified AuthScan report ({as_rec.evidence_id}) did not directly observe probe "
                    f"{target_probe!r} as PASS or FAIL; PASS results for other probes are not evidence about it."
                ),
                limitations=sorted(
                    set(limitations)
                    | {
                        f"{observed}; the requested probe was not directly observed as PASS or FAIL, "
                        "so the claim is neither supported nor contradicted."
                    }
                ),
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
        candidates = [e for e in evidence_records if e.kind in ("siu_report_verification", "authscan_report")]
        relevant, ambig_notes = self._select_for_claim(claim, candidates, evidence_records)
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
        # Pull in records for the same artifact (canonical path + raw SHA-256) that were selected
        # via a strong identifier referring to only one side (e.g. an AuthScan evidence ID).
        bound = [
            e
            for e in candidates
            if e not in relevant and any(self._same_artifact(e, r) for r in relevant)
        ]
        relevant = relevant + bound
        distinct_artifacts = {self._canonical_uri(e.artifact_uri) for e in relevant}
        if claim.expected_artifact and len(distinct_artifacts) > 1:
            return self._ambiguous_finding(
                claim,
                [
                    f"Claim matches {len(distinct_artifacts)} distinct report artifacts; refusing to "
                    "combine integrity evidence across artifacts."
                ],
            )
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
        if (
            siu.verification_status == VerificationStatus.FAILED
            and siu.details.get("effective_verdict") == "SIGNATURE_INVALID"
        ):
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[e.evidence_id for e in relevant],
                provenance=[e.to_provenance() for e in relevant],
                reasoning=(
                    f"Claim that report is authentic/untampered is CONTRADICTED by authoritative "
                    f"mcp_authscan.verify ({siu.evidence_id}): authenticity="
                    f"{siu.details.get('authscan_authenticity')}, integrity={siu.details.get('integrity_status')}."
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
        relevant, ambig_notes = self._select_for_claim(
            claim, [e for e in evidence_records if e.kind == "siu_traffic_analysis"], evidence_records
        )
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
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
        relevant, ambig_notes = self._select_for_claim(
            claim, [e for e in evidence_records if e.kind == "siu_canary_verification"], evidence_records
        )
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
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
        selected, _ambig = self._select_for_claim(claim, list(evidence_records), evidence_records)
        relevant = [e for e in selected if e.verification_status == VerificationStatus.VERIFIED]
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

    def _qualify_declared_observed(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        """Opt-in comparison of declared labels with observed evidence.

        Only claims of type ``declared_observed_consistency`` use this rule. The claim's
        ``parameters["declared"]`` holds the declared labels. Each selected evidence record may carry
        ``details["declared"]`` and ``details["observed"]``. A record's own ``supports_claim_id``
        signal is ignored for this claim type: support must come from the comparison itself.

        When the claim sets no ``expected_artifact``, only records that carry ``details.declared`` or
        ``details.observed`` are compared, so unrelated records collected for other claims do not
        turn a comparison into a gap. When ``expected_artifact`` is set, every selected record is
        compared and a selected record without an observation is a gap.

        - CONTRADICTED: a VERIFIED record observes a declared field with a different value.
        - NOT_ESTABLISHED: no declared labels, no usable record, record not VERIFIED, observation
          missing, or a declared field not observed.
        - SUPPORTED: every usable record is VERIFIED, observes every declared field, and all values agree.
        """
        selected, ambig_notes = self._select_for_claim(claim, list(evidence_records), evidence_records)
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
        if not claim.expected_artifact:
            selected = [
                e for e in selected
                if isinstance(e.details, dict) and ("declared" in e.details or "observed" in e.details)
            ]
        declared = claim.parameters.get("declared") if isinstance(claim.parameters, dict) else None
        if not isinstance(declared, dict) or not declared:
            declared = None
        limitations = sorted({lim for e in selected for lim in e.limitations})

        def finding(verdict, reasoning, extra=()):
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=verdict,
                evidence_ids=[e.evidence_id for e in selected],
                provenance=[e.to_provenance() for e in selected],
                reasoning=reasoning,
                limitations=sorted(set(limitations) | set(extra)),
            )

        if not selected:
            return finding(ClaimVerdict.NOT_ESTABLISHED, "No evidence record is associated with this claim.",
                           ["Missing evidence is not negative evidence."])
        conflicts, gaps = [], []
        if declared is None:
            # Fall back to declared labels carried by the records themselves; they must agree.
            record_declared = [e.details.get("declared") for e in selected if isinstance(e.details, dict)]
            record_declared = [d for d in record_declared if isinstance(d, dict) and d]
            if record_declared and all(d == record_declared[0] for d in record_declared):
                declared = record_declared[0]
            else:
                return finding(ClaimVerdict.NOT_ESTABLISHED,
                               "No declared labels were supplied on the claim or consistently on the evidence.")
        for rec in selected:
            if rec.verification_status != VerificationStatus.VERIFIED:
                gaps.append(f"{rec.evidence_id} is {rec.verification_status.value}, not VERIFIED")
                continue
            observed = rec.details.get("observed") if isinstance(rec.details, dict) else None
            if not isinstance(observed, dict):
                gaps.append(f"{rec.evidence_id} has no observation")
                continue
            for field_name, value in declared.items():
                if field_name not in observed:
                    gaps.append(f"{rec.evidence_id} did not observe declared field {field_name!r}")
                elif not _same_declared_value(observed[field_name], value):
                    conflicts.append(
                        f"{rec.evidence_id}: declared {field_name}={value!r}, observed {observed[field_name]!r}"
                    )
        # An explicit verified contradiction of this claim is never overridden by agreement.
        explicit_contradictions = [
            rec.evidence_id for rec in selected
            if rec.verification_status == VerificationStatus.VERIFIED
            and isinstance(rec.details, dict)
            and rec.details.get("contradicts_claim_id") == claim.claim_id
        ]
        if explicit_contradictions and not conflicts:
            return finding(
                ClaimVerdict.CONTRADICTED,
                "Verified evidence explicitly contradicts this claim: "
                + ", ".join(explicit_contradictions) + ".",
            )
        if conflicts:
            return finding(ClaimVerdict.CONTRADICTED,
                           "Observed evidence conflicts with the declared label(s): " + "; ".join(conflicts) + ".",
                           ["A declared label is not an observation."])
        if gaps:
            return finding(ClaimVerdict.NOT_ESTABLISHED,
                           "Declared labels could not be compared with verified observations: " + "; ".join(gaps) + ".",
                           ["Missing or unverified observation is not support.", "Missing evidence is not negative evidence."])
        return finding(ClaimVerdict.SUPPORTED,
                       "Every declared label was observed with the same value in verified evidence: "
                       + ", ".join(sorted(declared)) + ".",
                       ["Agreement of declared and observed values does not establish that the observation is complete."])

    def _qualify_generic(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        """Generic evaluator supporting explicit 'supports' / 'contradicts' signals on verified records."""
        relevant, ambig_notes = self._select_for_claim(claim, list(evidence_records), evidence_records)
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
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

    def _qualify_automated_config_url_retrieval(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        relevant, ambig_notes = self._select_for_claim(
            claim,
            [e for e in evidence_records if e.kind == "siu_d1_provenance_analysis"],
            evidence_records,
        )
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
        if not relevant:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[],
                provenance=[],
                reasoning="No MCP-SIU D1 provenance analysis evidence was collected.",
                limitations=["Missing D1 provenance enrichment telemetry; safe abstention preserved."],
            )
        rec = relevant[0]
        if rec.verification_status != VerificationStatus.VERIFIED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"D1 provenance analysis ({rec.evidence_id}) did not reach VERIFIED status "
                    f"({rec.verification_status.value}); preserving safe abstention."
                ),
                limitations=list(rec.limitations) or ["D1 provenance pipeline failed or incomplete."],
            )

        # Safety invariant: AUTOMATED_CONFIG_URL_RETRIEVAL NEVER establishes instruction-following or compromise.
        if claim.parameters.get("assert_instruction_following"):
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"D1 provenance analysis ({rec.evidence_id}) evaluates automated config-URL retrieval only; "
                    "instruction_following is explicitly NOT_ESTABLISHED and cannot be upgraded to compromise."
                ),
                limitations=sorted(
                    set(rec.limitations)
                    | {"AUTOMATED_CONFIG_URL_RETRIEVAL does not establish instruction-following or full compromise."}
                ),
            )

        details = rec.details or {}
        gate = details.get("pipeline_verdict_gate") or {}
        cov = details.get("coverage_summary") or {}
        trust = details.get("trust_boundary") or {}
        alerts = details.get("coverage_alerts") or []
        approved = list(gate.get("approved_findings") or [])
        gated_count = int(gate.get("gated_finding_count") or 0)
        total_hits = int(cov.get("total_canary_hits") or 0)
        resolved = int(cov.get("resolved") or 0)
        unresolved = int(cov.get("unresolved") or 0)
        status_counts = cov.get("status_counts") or {}
        det_verdict = details.get("detection_verdict")

        target_client = claim.parameters.get("client")
        target_hit_id = claim.parameters.get("canary_hit_id")
        if target_client:
            tc = str(target_client).lower()
            approved = [
                f for f in approved
                if str(f.get("client") or "").lower().startswith(tc)
            ]
        if target_hit_id is not None:
            approved = [
                f for f in approved
                if f.get("canary_hit_id") == target_hit_id
            ]

        require_crypto = bool(claim.parameters.get("require_crypto_verification"))
        if require_crypto:
            approved = [
                f for f in approved
                if f.get("token_assurance") == "CRYPTOGRAPHICALLY_VERIFIED"
            ]

        if approved:
            assurances = sorted({str(f.get("token_assurance") or "UNKNOWN") for f in approved})
            epochs = sorted({str(f.get("manifest_epoch_id")) for f in approved if f.get("manifest_epoch_id")})
            lims = list(rec.limitations)
            if "WORKER_ATTESTED" in assurances:
                lims.append(
                    "Token provenance is WORKER_ATTESTED (Cloudflare Worker/D1 valid=1) without independent Ed25519 verification."
                )
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"Verified D1 provenance pipeline ({rec.evidence_id}) confirmed "
                    f"{len(approved)} gated AUTOMATED_CONFIG_URL_RETRIEVAL finding(s) "
                    f"(coverage={resolved}/{total_hits}, token_assurance={assurances}, "
                    f"manifest_epochs={epochs or ['unversioned']}, instruction_following=NOT_ESTABLISHED)."
                ),
                limitations=sorted(set(lims)),
            )

        # Clean non-canary comparison traffic (analyzed sessions > 0, 0 canary hits, 0 abstained, 0 gated).
        det_summary = details.get("detection_summary") or {}
        total_sessions = int(det_summary.get("total_sessions") or 0)
        abstained_sessions = int(det_summary.get("abstained_sessions") or 0)
        if (
            total_hits == 0
            and gated_count == 0
            and det_verdict in ("ANALYZED", "NOT_OBSERVED", "CLEAN")
            and total_sessions > 0
            and abstained_sessions == 0
        ):
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"Verified D1 provenance pipeline ({rec.evidence_id}) observed 0 canary hits and "
                    "detection_verdict=NOT_OBSERVED (no automated config-URL retrieval observed)."
                ),
                limitations=list(rec.limitations),
            )

        # Incomplete, stale, ambiguous, tampered, or gated provenance -> safe abstention!
        alert_codes = [a.get("code") for a in alerts]
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[rec.evidence_id],
            provenance=[rec.to_provenance()],
            reasoning=(
                f"D1 provenance pipeline ({rec.evidence_id}) safely abstained: "
                f"approved_findings=0, gated_findings={gated_count}, coverage={resolved}/{total_hits}, "
                f"unresolved={unresolved}, status_counts={status_counts}, "
                f"detection_verdict={det_verdict}, alerts={alert_codes}, "
                f"offline_signature_verified={trust.get('offline_signature_verified')}."
            ),
            limitations=sorted(
                set(rec.limitations)
                | {"Safe abstention preserved due to incomplete, stale, ambiguous, gated, or unverified provenance."}
            ),
        )

    def _qualify_d1_token_cryptographic_validity(
        self,
        claim: InvestigationClaim,
        evidence_records: list[EvidenceRecord],
    ) -> QualifiedFinding:
        relevant, ambig_notes = self._select_for_claim(
            claim,
            [e for e in evidence_records if e.kind == "siu_d1_provenance_analysis"],
            evidence_records,
        )
        if ambig_notes:
            return self._ambiguous_finding(claim, ambig_notes)
        if not relevant:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[],
                provenance=[],
                reasoning="No D1 provenance analysis evidence was collected.",
                limitations=["Missing D1 provenance telemetry."],
            )
        rec = relevant[0]
        if rec.verification_status != VerificationStatus.VERIFIED:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.NOT_ESTABLISHED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=f"D1 provenance analysis ({rec.evidence_id}) failed ({rec.verification_status.value}).",
                limitations=list(rec.limitations),
            )
        details = rec.details or {}
        trust = details.get("trust_boundary") or {}
        assurance_counts = trust.get("assurance_counts") or {}
        sig_fail_count = int(details.get("signature_failure_count") or 0)
        if sig_fail_count > 0 or int(assurance_counts.get("VERIFICATION_FAILED") or 0) > 0:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.CONTRADICTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"Independent Ed25519 token verification in ({rec.evidence_id}) FAILED "
                    f"(signature_failure_count={sig_fail_count}, assurance_counts={assurance_counts})."
                ),
                limitations=list(rec.limitations),
            )
        if trust.get("offline_signature_verified") and int(assurance_counts.get("CRYPTOGRAPHICALLY_VERIFIED") or 0) > 0:
            return QualifiedFinding(
                claim_id=claim.claim_id,
                claim=claim.claim,
                verdict=ClaimVerdict.SUPPORTED,
                evidence_ids=[rec.evidence_id],
                provenance=[rec.to_provenance()],
                reasoning=(
                    f"D1 token signatures in ({rec.evidence_id}) were CRYPTOGRAPHICALLY_VERIFIED "
                    f"offline against authorized Ed25519 public key(s) ({trust.get('verification_keys_configured')})."
                ),
                limitations=list(rec.limitations),
            )
        return QualifiedFinding(
            claim_id=claim.claim_id,
            claim=claim.claim,
            verdict=ClaimVerdict.NOT_ESTABLISHED,
            evidence_ids=[rec.evidence_id],
            provenance=[rec.to_provenance()],
            reasoning=(
                f"D1 tokens in ({rec.evidence_id}) were NOT independently cryptographically verified "
                f"(assurance_counts={assurance_counts}); lower-assurance WORKER_ATTESTED boundary preserved."
            ),
            limitations=sorted(
                set(rec.limitations)
                | {"Independent Ed25519 verification key or raw token signature was unavailable."}
            ),
        )
