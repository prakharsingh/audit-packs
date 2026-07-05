import pathlib
import pytest
from audit_packs_core.models import Finding
from audit_packs_mapping.packs import load_pack, map_findings, iter_controls

PACKS = str(pathlib.Path(__file__).parent.parent / "packs")


def _finding(check_id, engine="checkov"):
    return Finding(check_id, engine, "main.tf", 11, "high", "msg", "ev")


def test_load_pack_validates_required_keys(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("title: missing id and controls\n")
    with pytest.raises(ValueError):
        load_pack(str(bad))


def test_map_findings_canonical_nist():
    cfs = map_findings([_finding("CKV_AWS_19")], PACKS, ["nist-800-53"])
    assert len(cfs) == 1
    assert (cfs[0].framework, cfs[0].control_id) == ("nist-800-53", "SC-13")
    assert cfs[0].control_title == "Cryptographic Protection"


def test_map_findings_crosswalk_soc2():
    # CKV_AWS_67 lives in AU-2 (and AU-3) in NIST, which maps to CC7.2 (and others).
    cfs = map_findings([_finding("CKV_AWS_67")], PACKS, ["soc2"])
    assert len(cfs) >= 1
    mapped_controls = {cf.control_id for cf in cfs}
    assert "CC7.2" in mapped_controls  # CC7.2 maps_to [AU-2, AU-3], AU-2 has CKV_AWS_67
    assert all(cf.framework == "soc2" for cf in cfs)


def test_map_findings_unmapped_check_is_dropped():
    assert map_findings([_finding("CKV_AWS_999")], PACKS, ["nist-800-53"]) == []


def test_semgrep_custom_id_maps_to_nist():
    cfs = map_findings(
        [_finding("weak-cipher", engine="semgrep")], PACKS, ["nist-800-53"]
    )
    assert len(cfs) == 1
    assert cfs[0].control_id == "SC-13"


# --- Phase 1: iter_controls ---


def test_iter_controls_canonical_returns_all_controls():
    controls = iter_controls(PACKS, "nist-800-53")
    ids = {c["id"] for c in controls}
    # All 8 original controls must be present
    assert {"SC-13", "SC-28", "SC-8", "SC-7", "AC-3", "AC-6", "IA-5", "AU-2"}.issubset(
        ids
    )


def test_iter_controls_canonical_has_check_ids():
    controls = iter_controls(PACKS, "nist-800-53")
    sc13 = next(c for c in controls if c["id"] == "SC-13")
    # check_ids is a list of (engine, check_id) tuples
    assert ("checkov", "CKV_AWS_19") in sc13["check_ids"]
    assert ("semgrep", "weak-cipher") in sc13["check_ids"]


def test_iter_controls_crosswalk_returns_all_soc2_controls():
    controls = iter_controls(PACKS, "soc2")
    ids = {c["id"] for c in controls}
    # All 6 original technical criteria must be present
    assert {"CC6.1", "CC6.3", "CC6.6", "CC6.7", "CC7.2", "CC8.1"}.issubset(ids)


def test_iter_controls_crosswalk_resolves_check_ids():
    """SOC 2 CC7.2 maps_to AU-2, which has CKV_AWS_67."""
    controls = iter_controls(PACKS, "soc2")
    cc72 = next(c for c in controls if c["id"] == "CC7.2")
    assert ("checkov", "CKV_AWS_67") in cc72["check_ids"]


def test_iter_controls_manual_entry_has_empty_check_ids(tmp_path):
    (tmp_path / "nist-800-53").mkdir()
    (tmp_path / "nist-800-53" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: nist-800-53\ntitle: NIST\ncontrols:\n"
        "  - id: SC-13\n    title: Crypto\n"
        "    mappings:\n      - {engine: checkov, check_id: CKV_AWS_19}\n"
        "    evidence_requirements: []\n"
    )
    (tmp_path / "test-fw").mkdir()
    (tmp_path / "test-fw" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: test-fw\ntitle: Test Framework\n"
        "crosswalk: nist-800-53\ncontrols:\n"
        "  - {id: GOV-1, title: Governance, assessment: manual, evidence_requirements: []}\n"
        "  - {id: TECH-1, title: Technical, maps_to: [SC-13], evidence_requirements: []}\n"
    )
    controls = iter_controls(str(tmp_path), "test-fw")
    gov = next(c for c in controls if c["id"] == "GOV-1")
    tech = next(c for c in controls if c["id"] == "TECH-1")
    assert gov["check_ids"] == []
    assert gov["assessment"] == "manual"
    assert ("checkov", "CKV_AWS_19") in tech["check_ids"]


def test_map_findings_crosswalk_with_manual_only_controls_does_not_raise(tmp_path):
    (tmp_path / "nist-800-53").mkdir()
    (tmp_path / "nist-800-53" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: nist-800-53\ntitle: NIST\ncontrols:\n"
        "  - id: SC-13\n    title: Crypto\n"
        "    mappings:\n      - {engine: checkov, check_id: CKV_AWS_19}\n"
        "    evidence_requirements: []\n"
    )
    (tmp_path / "mixed-fw").mkdir()
    (tmp_path / "mixed-fw" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: mixed-fw\ntitle: Mixed\n"
        "crosswalk: nist-800-53\ncontrols:\n"
        "  - {id: MAN-1, title: Manual Only, assessment: manual, evidence_requirements: []}\n"
        "  - {id: TECH-1, title: Technical, maps_to: [SC-13], evidence_requirements: []}\n"
    )
    cfs = map_findings([_finding("CKV_AWS_19")], str(tmp_path), ["mixed-fw"])
    assert len(cfs) == 1
    assert cfs[0].control_id == "TECH-1"


def test_map_findings_crosswalk_one_check_id_maps_to_multiple_framework_controls(
    tmp_path,
):
    (tmp_path / "nist-800-53").mkdir()
    (tmp_path / "nist-800-53" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: nist-800-53\ntitle: NIST\ncontrols:\n"
        "  - id: AU-2\n    title: Audit Events\n"
        "    mappings:\n      - {engine: checkov, check_id: CKV_AWS_67}\n"
        "    evidence_requirements: []\n"
    )
    (tmp_path / "fw").mkdir()
    (tmp_path / "fw" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: fw\ntitle: FW\n"
        "crosswalk: nist-800-53\ncontrols:\n"
        "  - {id: CTRL-A, title: Control A, maps_to: [AU-2], evidence_requirements: []}\n"
        "  - {id: CTRL-B, title: Control B, maps_to: [AU-2], evidence_requirements: []}\n"
    )
    cfs = map_findings([_finding("CKV_AWS_67")], str(tmp_path), ["fw"])
    ids = {cf.control_id for cf in cfs}
    assert ids == {"CTRL-A", "CTRL-B"}


def test_map_findings_all_manual_crosswalk_does_not_raise(tmp_path):
    (tmp_path / "nist-800-53").mkdir()
    (tmp_path / "nist-800-53" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: nist-800-53\ntitle: NIST\ncontrols:\n"
        "  - id: SC-13\n    title: Crypto\n"
        "    mappings:\n      - {engine: checkov, check_id: CKV_AWS_19}\n"
        "    evidence_requirements: []\n"
    )
    (tmp_path / "manual-fw").mkdir()
    (tmp_path / "manual-fw" / "controls.yaml").write_text(
        "schema_version: '2'\nframework: manual-fw\ntitle: Manual\n"
        "crosswalk: nist-800-53\ncontrols:\n"
        "  - {id: GOV-1, title: Gov Only, assessment: manual, evidence_requirements: []}\n"
    )
    cfs = map_findings([_finding("CKV_AWS_19")], str(tmp_path), ["manual-fw"])
    assert cfs == []


def test_map_findings_populates_evidence_requirements(tmp_path):
    (tmp_path / "nist-800-53").mkdir()
    (tmp_path / "nist-800-53" / "controls.yaml").write_text(
        "schema_version: '2'\n"
        "framework: nist-800-53\n"
        "title: NIST\n"
        "controls:\n"
        "  - id: SC-13\n"
        "    title: Crypto\n"
        "    mappings:\n"
        "      - {engine: checkov, check_id: CKV_AWS_19}\n"
        "    evidence_requirements:\n"
        "      - {type: code_snippet, description: Algorithm used}\n"
    )
    finding = Finding("CKV_AWS_19", "checkov", "main.tf", 1, "high", "msg", "ev")
    cfs = map_findings([finding], str(tmp_path), ["nist-800-53"])
    assert len(cfs) == 1
    assert len(cfs[0].evidence_requirements) == 1
    assert cfs[0].evidence_requirements[0]["type"] == "code_snippet"


# --- Trivy mappings ---


def test_trivy_avd_maps_to_sc28():
    cfs = map_findings(
        [Finding("AVD-AWS-0132", "trivy", "main.tf", 5, "high", "msg", "ev")],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) == 1
    assert cfs[0].control_id == "SC-28"


def test_trivy_avd_maps_to_sc7():
    cfs = map_findings(
        [Finding("AVD-AWS-0107", "trivy", "main.tf", 5, "high", "msg", "ev")],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "SC-7" for cf in cfs)


def test_trivy_avd_maps_to_ia5():
    cfs = map_findings(
        [Finding("AVD-AWS-0025", "trivy", "main.tf", 5, "high", "msg", "ev")],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "IA-5" for cf in cfs)


# --- tfsec mappings ---


def test_tfsec_s3_encryption_maps_to_sc28():
    cfs = map_findings(
        [
            Finding(
                "aws-s3-enable-bucket-encryption",
                "tfsec",
                "main.tf",
                3,
                "high",
                "msg",
                "ev",
            )
        ],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "SC-28" for cf in cfs)


def test_tfsec_iam_no_root_maps_to_ac6():
    cfs = map_findings(
        [
            Finding(
                "aws-iam-no-root-usage", "tfsec", "main.tf", 1, "critical", "msg", "ev"
            )
        ],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "AC-6" for cf in cfs)


def test_tfsec_secrets_maps_to_ia5():
    cfs = map_findings(
        [
            Finding(
                "general-secrets-no-plaintext-exposure",
                "tfsec",
                "main.tf",
                5,
                "high",
                "msg",
                "ev",
            )
        ],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "IA-5" for cf in cfs)


# --- gitleaks mappings ---


def test_gitleaks_aws_key_maps_to_ia5():
    cfs = map_findings(
        [
            Finding(
                "aws-access-token", "gitleaks", "config.py", 7, "critical", "msg", "ev"
            )
        ],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs) >= 1
    assert any(cf.control_id == "IA-5" for cf in cfs)


def test_gitleaks_private_key_maps_to_ia5_and_sc13():
    cfs = map_findings(
        [Finding("private-key", "gitleaks", "config.py", 2, "critical", "msg", "ev")],
        PACKS,
        ["nist-800-53"],
    )
    control_ids = {cf.control_id for cf in cfs}
    assert "IA-5" in control_ids
    assert "SC-13" in control_ids


def test_nist_agent_wildcard_mapping_to_si2_and_cc74():
    # 1. NIST mapping to SI-2
    cfs_nist = map_findings(
        [
            Finding(
                "NIST-800-53-001",
                "nist-800-53-agent",
                "requirements.txt",
                1,
                "high",
                "msg",
                "ev",
            )
        ],
        PACKS,
        ["nist-800-53"],
    )
    assert len(cfs_nist) == 1
    assert cfs_nist[0].control_id == "SI-2"
    assert cfs_nist[0].control_title == "Flaw Remediation"

    # 2. SOC2 mapping to CC7.4 (Incident Response and Recovery, which maps to SI-2)
    cfs_soc2 = map_findings(
        [
            Finding(
                "NIST-800-53-001",
                "nist-800-53-agent",
                "requirements.txt",
                1,
                "high",
                "msg",
                "ev",
            )
        ],
        PACKS,
        ["soc2"],
    )
    assert len(cfs_soc2) >= 1
    assert any(cf.control_id == "CC7.4" for cf in cfs_soc2)


def test_iter_controls_missing_crosswalk_returns_empty(tmp_path, capsys):
    """iter_controls should return [] and warn when crosswalk pack is missing."""
    import yaml

    pack_dir = tmp_path / "orphan"
    pack_dir.mkdir()
    (pack_dir / "controls.yaml").write_text(
        yaml.dump(
            {
                "framework": "orphan",
                "crosswalk": "does-not-exist",
                "controls": [{"id": "O-1", "title": "T", "maps_to": ["SC-1"]}],
            }
        )
    )
    result = iter_controls(str(tmp_path), "orphan")
    assert result == [], "should return empty list when crosswalk is missing"
    captured = capsys.readouterr()
    assert "does-not-exist" in captured.err
