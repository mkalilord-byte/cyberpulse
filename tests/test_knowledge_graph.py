from app.knowledge_graph import build_graph


class Result:
    def __init__(self, rows): self.rows = rows
    def mappings(self): return self
    def all(self): return self.rows


class FakeDB:
    def __init__(self): self.statements = []
    def execute(self, statement, params=None):
        sql = str(statement)
        self.statements.append((sql, params or {}))
        if "FROM iocs" in sql: return Result([{"id":1,"ioc_value":"evil.example","ioc_type":"domain","source_name":"Feed A","malware":"ExampleMalware","confidence":80,"reputation_score":90,"reference":None,"last_seen":None}])
        if "FROM events" in sql: return Result([{"id":2,"title":"Exploit CVE-2026-12345","summary":"","url":"https://feed.test/e","source_name":"Feed B","external_id":None,"published_at":None,"category":"vulnerability"}])
        if "FROM attack_objects" in sql: return Result([{"id":3,"stix_id":"attack-pattern--1","object_type":"attack-pattern","external_id":"T1059","name":"Command and Scripting Interpreter","url":"https://attack.mitre.org/techniques/T1059/","aliases":"[]"}])
        if "FROM attack_relationships" in sql or "FROM intelligence_correlations" in sql or "FROM external_surface_assets" in sql: return Result([])
        return Result([])
    def commit(self): pass


def test_graph_builds_source_backed_nodes_and_relationships():
    nodes, edges = build_graph(FakeDB())
    assert any(n["type"] == "ioc" and n["label"] == "evil.example" for n in nodes.values())
    assert any(n["type"] == "vulnerability" and n["label"] == "CVE-2026-12345" for n in nodes.values())
    assert any(e["relationship"] == "associated_with_malware" for e in edges.values())
