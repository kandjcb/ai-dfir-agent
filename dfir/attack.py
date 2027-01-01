"""MITRE ATT&CK for the web page: tactics, APT groups that use similar techniques, Navigator layer. No AI here."""
import json, os

ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
         "stealth", "defense-evasion", "defense-impairment", "credential-access", "discovery", "lateral-movement",
         "collection", "command-and-control", "exfiltration", "impact"]
_memo = {}


def load(cfg):
    """Read the big MITRE file once and keep a small copy in the cache folder."""
    path = os.path.expanduser(cfg.get("attack_json") or "")
    if not os.path.isfile(path):
        return None
    st = os.stat(path)
    key = f"{path}|{st.st_size}|{st.st_mtime}"
    if key in _memo:
        return _memo[key]
    small = os.path.join(cfg["cache_dir"], "attack_small.json")
    if os.path.exists(small):
        d = json.load(open(small))
        if d.get("key") == key:
            _memo[key] = d
            return d
    objs = json.load(open(path)).get("objects", [])
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    ext = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    tech = {o["id"]: ext(o) for o in live if o.get("type") == "attack-pattern"}
    group = {o["id"]: o["name"] for o in live if o.get("type") == "intrusion-set"}
    d = {"key": key, "version": next((o.get("x_mitre_version", "") for o in objs if o.get("type") == "x-mitre-collection"), ""),
         "techniques": {ext(o): {"name": o["name"], "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", [])]}
                        for o in live if o.get("type") == "attack-pattern"},
         "groups": {n: [] for n in group.values()}}
    for o in live:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and o["source_ref"] in group and tech.get(o["target_ref"]):
            d["groups"][group[o["source_ref"]]].append(tech[o["target_ref"]])
    os.makedirs(cfg["cache_dir"], exist_ok=True)
    json.dump(d, open(small + ".tmp", "w"))
    os.replace(small + ".tmp", small)
    _memo[key] = d
    return d


def summary(cfg, found):
    """found = technique ids kept in the case. Similar groups are a comparison, NOT an attribution."""
    d, found = load(cfg), sorted(set(found))
    if not d:
        return {"tactics": [], "groups": [], "version": ""}
    tac = {}
    for t in found:
        for k in d["techniques"].get(t, {}).get("tactics", []):
            tac.setdefault(k, []).append(t)
    rank = lambda k: ORDER.index(k) if k in ORDER else 99
    groups = []
    for name, used in d["groups"].items():
        common = sorted(set(used) & set(found))
        if common:
            groups.append({"name": name, "common": common, "known": len(set(used))})
    groups.sort(key=lambda g: (-len(g["common"]), g["known"], g["name"]))
    return {"tactics": [{"name": k.replace("-", " ").capitalize(), "techniques": tac[k]} for k in sorted(tac, key=rank)],
            "groups": groups[:8], "total": len(found), "version": d["version"]}


def layer(cfg, findings, name):
    """File for the MITRE ATT&CK Navigator web site (Open existing layer)."""
    color = {"high": "#b3322b", "medium": "#e08a2e", "low": "#f0cf65"}
    v = ((load(cfg) or {}).get("version") or "").split(".")[0]
    return {"name": name, "domain": "enterprise-attack", "versions": {"layer": "4.5", **({"attack": v} if v else {})},
            "description": "Techniques found by the AI agent",
            "techniques": [{"techniqueID": f["technique_id"], "color": color[f["confidence"]], "comment": f["title"], "enabled": True} for f in findings],
            "legendItems": [{"label": k + " confidence", "color": c} for k, c in color.items()]}
