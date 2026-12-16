import json

import pytest

from warden.audit import GENESIS, AuditLog, read, verify


def write(path, n):
    log = AuditLog(path)
    for i in range(n):
        log.append({"event": "decision", "i": i})
    log.close()


def lines(path):
    return path.read_text().splitlines()


def test_chain_verifies_and_links(tmp_path):
    p = tmp_path / "a.jsonl"
    write(p, 5)
    r = verify(p)
    assert r.ok and r.count == 5
    records = read(p)
    assert records[0]["prev"] == GENESIS
    assert all(records[i]["prev"] == records[i - 1]["hash"] for i in range(1, 5))
    assert r.head == records[-1]["hash"]


def test_reopen_continues_the_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    write(p, 3)
    write(p, 2)
    r = verify(p)
    assert r.ok and r.count == 5
    assert [rec["seq"] for rec in read(p)] == [0, 1, 2, 3, 4]


def test_edit_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    write(p, 4)
    ls = lines(p)
    rec = json.loads(ls[1])
    rec["i"] = 99  # rewrite history: change what was decided
    ls[1] = json.dumps(rec)
    p.write_text("\n".join(ls) + "\n")
    r = verify(p)
    assert not r.ok and r.count == 1 and "line 2" in r.error


def test_edit_with_recomputed_hash_breaks_the_next_link(tmp_path):
    from warden.audit import record_hash

    p = tmp_path / "a.jsonl"
    write(p, 4)
    ls = lines(p)
    rec = json.loads(ls[1])
    rec["i"] = 99
    rec["hash"] = record_hash(rec)  # attacker recomputes this line's hash
    ls[1] = json.dumps(rec)
    p.write_text("\n".join(ls) + "\n")
    r = verify(p)
    assert not r.ok and "line 3" in r.error


def test_deletion_and_reordering_are_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    write(p, 4)
    ls = lines(p)
    p.write_text("\n".join([ls[0], ls[2], ls[3]]) + "\n")
    assert not verify(p).ok
    p.write_text("\n".join([ls[1], ls[0], ls[2], ls[3]]) + "\n")
    assert not verify(p).ok


def test_tail_truncation_is_not_detectable_without_the_head(tmp_path):
    # Documented limit: cutting the last lines leaves a valid shorter chain.
    # Comparing against an externally stored head hash catches it.
    p = tmp_path / "a.jsonl"
    write(p, 4)
    head = verify(p).head
    p.write_text("\n".join(lines(p)[:3]) + "\n")
    r = verify(p)
    assert r.ok and r.count == 3 and r.head != head


def test_refuses_to_append_to_a_broken_log(tmp_path):
    p = tmp_path / "a.jsonl"
    write(p, 2)
    p.write_text(p.read_text().replace('"i":0', '"i":7'))
    with pytest.raises(ValueError, match="broken audit log"):
        AuditLog(p)
