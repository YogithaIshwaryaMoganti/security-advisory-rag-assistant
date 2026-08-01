from sec_rag.retrieval.retriever import extract_ids, extract_severity


def test_extract_ids_finds_cve_and_ghsa():
    ids = extract_ids("Compare cve-2021-44228 against GHSA-jfh8-c2jp-5v3q please")
    assert set(ids) == {"CVE-2021-44228", "GHSA-JFH8-C2JP-5V3Q"}


def test_extract_ids_empty_when_none_present():
    assert extract_ids("what's the worst vulnerability in nginx?") == []


def test_extract_severity_matches_known_word():
    assert extract_severity("show me critical severity issues") == "CRITICAL"
    assert extract_severity("any high risk bugs in redis") == "HIGH"


def test_extract_severity_none_when_absent():
    assert extract_severity("what about postgresql") is None
