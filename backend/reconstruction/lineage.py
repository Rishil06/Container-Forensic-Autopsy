"""Builds the REGISTRY -> IMAGE -> CONTAINER -> PROCESS -> NETWORK -> ATTACK graph from preserved evidence only.
Unavailable provenance (registry, digest, build commit) is shown as 'unavailable' - never invented."""
LAYERS = ["Registry", "Image", "Container", "Process", "Network", "Attack"]


def build_lineage(container, image, events, findings, idx):
    ev = {e["evidence_id"]: e for e in events}
    nodes, edges = {}, set()

    def node(nid, layer, typ, label, sub="", **extra):
        nodes.setdefault(nid, {"id": nid, "layer": layer, "type": typ, "label": label, "sub": sub, **extra})

    reg = (image or {}).get("registry")
    node("registry", 0, "registry", reg or "Registry unavailable", "" if reg else "image was not pulled from a registry or digest unknown",
         available=bool(reg))
    img_id = (image or {}).get("image_id") or "unknown-image"
    digests = (image or {}).get("repo_digests") or []
    node("image", 1, "image", (image or {}).get("name_tag") or container.get("image_ref") or "unknown image",
         (digests[0] if digests else "digest unavailable") + f" | id {img_id[7:19]}", available=bool(image))
    node("container", 2, "container", container.get("name") or container["container_id"][:12],
         f"{container['container_id'][:12]} | " + ("deleted" if container.get("deleted_at") else container.get("status") or ""))
    edges.add(("registry", "image"))
    edges.add(("image", "container"))

    def proc_node_for(e):
        if e["type"] == "PROCESS":
            return e
        return idx.owner(e["payload"].get("pid"), e["time"]) if e["payload"].get("pid") else None

    relevant = set()
    net_for_attack = {}
    attack_nodes = []
    for f in findings:
        if f["severity"] == "info" or f["severity"] == "low":
            continue
        aid = "atk:" + f["finding_id"]
        attack_nodes.append((f, aid))
        node(aid, 5, "attack", f["title"], f"{f['kind']} | {f['severity']}", finding_id=f["finding_id"], severity=f["severity"], kind=f["kind"])
        procs, nets = [], []
        for eid in f["supporting_evidence"]:
            e = ev.get(eid)
            if not e:
                continue
            p = proc_node_for(e)
            if p:
                procs.append(p)
            if e["type"] == "NETWORK" and e["payload"].get("direction") == "outbound":
                nets.append(e)
        net_for_attack[aid] = (procs, nets)
        for p in procs:
            relevant.add(p["evidence_id"])

    # include ancestors so the chain reaches the container
    def add_ancestors(e):
        seen = 0
        while e and seen < 20:
            relevant.add(e["evidence_id"])
            par = idx.parent(e)
            if par is e:
                break
            e, seen = par, seen + 1

    for eid in list(relevant):
        add_ancestors(ev[eid])
    for eid in list(relevant)[:60]:
        e = ev[eid]
        p = e["payload"]
        nid = "p:" + eid
        node(nid, 3, "process", p.get("name") or "process", (p.get("cmdline") or "")[:70] + f" | pid {p.get('pid')}",
             evidence_id=eid, tags=e["tags"])
        par = idx.parent(e)
        if par and par is not e and par["evidence_id"] in relevant:
            edges.add(("p:" + par["evidence_id"], nid))
        else:
            edges.add(("container", nid))

    for f, aid in attack_nodes:
        procs, nets = net_for_attack[aid]
        linked = False
        for n in nets:
            pl = n["payload"]
            nid = f"n:{pl.get('dst_ip')}:{pl.get('dst_port')}"
            node(nid, 4, "network", f"{pl.get('dst_ip')}:{pl.get('dst_port')}", str(pl.get("proto", "")).upper() + " outbound")
            owner = idx.owner(pl.get("pid"), n["time"])
            if owner and ("p:" + owner["evidence_id"]) in nodes:
                edges.add(("p:" + owner["evidence_id"], nid))
            else:
                edges.add(("container", nid))
            edges.add((nid, aid))
            linked = True
        if not linked:
            added = False
            for p in procs:
                if ("p:" + p["evidence_id"]) in nodes:
                    edges.add(("p:" + p["evidence_id"], aid))
                    added = True
            if not added:
                edges.add(("container", aid))
    return {"layers": LAYERS, "nodes": list(nodes.values()), "edges": [{"from": a, "to": b} for a, b in sorted(edges)]}
