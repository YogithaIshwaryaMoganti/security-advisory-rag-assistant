from sec_rag.ingestion.chunker import (
    CHUNK_OVERLAP_WORDS,
    CHUNK_SIZE_WORDS,
    chunk_advisory,
)
from sec_rag.ingestion.schema import Advisory


def make_advisory(description: str) -> Advisory:
    return Advisory(
        id="CVE-2024-0001",
        source="nvd",
        summary=description[:50],
        description=description,
        cvss_score=9.8,
        cvss_severity="CRITICAL",
        cwe_ids=["CWE-502"],
        affected_packages=["apache:log4j"],
        published="2024-01-01T00:00:00",
    )


def test_short_description_produces_single_chunk():
    advisory = make_advisory("A short vulnerability description.")
    chunks = chunk_advisory(advisory)
    assert len(chunks) == 1
    assert chunks[0].chunk_id == "CVE-2024-0001::chunk0"
    assert chunks[0].metadata["cvss_score"] == 9.8
    assert chunks[0].metadata["affected_packages"] == "apache:log4j"


def test_long_description_produces_overlapping_chunks():
    words = [f"word{i}" for i in range(CHUNK_SIZE_WORDS * 3)]
    advisory = make_advisory(" ".join(words))
    chunks = chunk_advisory(advisory)
    assert len(chunks) > 1
    # Overlap: the tail of one chunk should reappear at the head of the next.
    first_tail = chunks[0].text.split()[-CHUNK_OVERLAP_WORDS:]
    second_head = chunks[1].text.split()[:CHUNK_OVERLAP_WORDS]
    assert first_tail == second_head


def test_empty_description_produces_no_chunks():
    advisory = make_advisory("")
    advisory.summary = ""
    assert chunk_advisory(advisory) == []


def test_metadata_has_no_none_values():
    advisory = make_advisory("Some text here.")
    advisory.cvss_score = None
    advisory.cvss_severity = None
    chunks = chunk_advisory(advisory)
    assert chunks[0].metadata["cvss_score"] == -1.0
    assert chunks[0].metadata["cvss_severity"] == "UNKNOWN"
