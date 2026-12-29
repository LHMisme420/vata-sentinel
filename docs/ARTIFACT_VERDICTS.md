# Artifact-bound security verdicts

A version label is not a content identifier. An assessment can be validly signed
but inapplicable to a different package with the same version, to a different
registry, or to a different security claim.

The offline artifact-verdict control reuses Sentinel's Ed25519 report signing
and SHA-256. A reviewer signs an explicit security verdict and claim identifier,
the SHA-256 of the exact artifact file and assessment file, the exact HTTPS
registry URL, issuance time and expiration. The verification caller must supply
the same local files, an independently determined registry URL and claim ID,
and pinned reviewer keys. Registry strings are compared exactly (including
path, case and trailing slash); no wildcard or redirect equivalence is inferred.

## Example

Use an existing reviewed assessment and the exact artifact that was assessed.
The reviewer, not the model, supplies the claim and verdict. Replace the UTC
expiry with the reviewer-approved expiration for this assessment.

```sh
vata-sentinel keygen --out-dir reviewer-keys --key-id reviewer
vata-sentinel sign-artifact-verdict package.whl assessment.json \
  --source-registry https://pypi.org/simple/ \
  --claim release-policy-v1 --verdict SUPPORTED \
  --valid-until 2027-01-01T00:00:00Z \
  --sign-key reviewer-keys/operator.key --key-id reviewer \
  --out signed-artifact-verdict.json
vata-sentinel verify-artifact-verdict signed-artifact-verdict.json package.whl assessment.json \
  --expected-registry https://pypi.org/simple/ \
  --expected-claim release-policy-v1 --pub reviewer-keys/operator.pub.json
```

The verification result distinguishes binding applicability
(`binding_verdict`) from the reviewer's signed conclusion (`attested_verdict`).
The latter is only exposed when the binding is supported. Exit 0 requires both
a supported binding and a SUPPORTED attested verdict. Exit 5 indicates a
contradicted binding or attested verdict; exit 4 indicates not established
(including expired/untrusted records or insufficient evidence); exit 10
indicates malformed CLI input. These are separate from legacy report commands.

## Trust boundaries

- Neither command fetches a package, scans a target, executes the package, nor
  evaluates the security findings in the assessment contents. The signer
  attests an already reviewed conclusion; signing does not create evidence.
- The expected registry must come from trusted acquisition records or policy,
  not from the signed record or an untrusted model. A match of registry strings
  does **not** independently prove that the file was downloaded from that registry.
  Separate acquisition provenance, registry attestations or independently
  verified transport evidence are still required for that assertion.
- A valid signature is evidence of a pinned signer's attestation, not proof of
  safety, reviewer independence, completeness, or continuing trust after key
  compromise. Expired attestations require a fresh review.
- Verify the immutable artifact actually used at the decision boundary; a
  local file check does not prevent changes after verification. This does not
  modify the existing incident action gate or override mechanism. Integrators
  must enforce this check where artifact-specific decisions are made.
