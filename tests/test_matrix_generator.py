import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_generator():
    path = ROOT / "scripts" / "generate_control_matrix.py"
    spec = importlib.util.spec_from_file_location("generate_control_matrix", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gen = _load_generator()


def test_matrix_contains_gitleaks_under_ia5():
    matrix = gen.generate_matrix()
    # IA-5 must now include gitleaks entries that were missing before
    assert "aws-access-token" in matrix
    assert "gitleaks" in matrix


def test_matrix_contains_trivy_under_sc8():
    matrix = gen.generate_matrix()
    assert "AVD-AWS-0020" in matrix


def test_matrix_contains_ast_rules():
    matrix = gen.generate_matrix()
    # AST-001 should appear under SC-8/SC-28; AST-003 under AU-3
    assert "AST-001" in matrix
    assert "AST-003" in matrix


def test_matrix_uses_2022_iso_ids():
    matrix = gen.generate_matrix()
    # Post-D.2 renumbering: 2022 IDs must appear
    assert "A.8.24" in matrix
    assert "A.8.15" in matrix
    # Old 2013 IDs must NOT appear as control IDs
    assert "| A.10.1.1 |" not in matrix
    assert "| A.12.4.1 |" not in matrix


def test_matrix_uses_pci_v4_ids():
    matrix = gen.generate_matrix()
    # Post-D.1 renumbering: v4.0 IDs must appear
    assert "Req-3.5.1" in matrix
    assert "Req-4.2.1" in matrix
    # Old v3.2.1 IDs must NOT appear as control IDs
    assert "| Req-3.4 |" not in matrix
    assert "| Req-4.1 |" not in matrix


def test_matrix_contains_markers_after_update(tmp_path):
    # generate_matrix() returns content between markers; update_readme writes it
    # Just validate the generator produces non-empty output with the expected structure
    matrix = gen.generate_matrix()
    assert (
        "<!-- MATRIX_START -->" not in matrix
    )  # markers are outside the returned block
    assert "NIST SP 800-53" in matrix
    assert "| Control ID |" in matrix
