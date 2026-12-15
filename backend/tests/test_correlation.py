from app.correlation import UNMAPPED, technique_for


def test_powershell_execution_maps_to_subtechnique():
    payload = {
        "process": "powershell.exe",
        "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "command_line": "powershell.exe -EncodedCommand AAAA",
        "event_type": "process_create",
    }
    technique = technique_for("Malware Execution", payload)
    assert technique.code == "T1059.001"
    assert technique.name == "PowerShell"


def test_other_interpreters_keep_parent_technique():
    payload = {"process": "cmd.exe", "command_line": "cmd.exe /c whoami"}
    assert technique_for("Malware Execution", payload).code == "T1059"


def test_powershell_text_does_not_change_other_categories():
    payload = {"process": "powershell.exe"}
    assert technique_for("Brute Force", payload).code == "T1110"


def test_unknown_category_is_unmapped():
    assert technique_for("Categoria inexistente", {}) is UNMAPPED
