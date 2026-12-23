"""Read existing Nmap XML files."""
from pathlib import Path
import re

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException


# Nmap emits this harmless document-type marker in every ``-oX`` report.  It
# has no internal or external subset.  Remove only that exact declaration and
# keep defusedxml's DTD/entity protections enabled for everything else.
_NMAP_DOCTYPE = re.compile(br"<!DOCTYPE[ \t\r\n]+nmaprun[ \t\r\n]*>")


def _without_standard_nmap_doctype(document):
    matches = list(_NMAP_DOCTYPE.finditer(document))
    if len(matches) > 1:
        raise ValueError("O XML contém declarações DOCTYPE duplicadas.")
    if not matches:
        return document
    match = matches[0]
    return document[:match.start()] + document[match.end():]


def parse_nmap(path):
    return parse_nmap_document(Path(path).read_bytes())


def parse_nmap_document(content):
    try:
        document = _without_standard_nmap_doctype(content)
        root = SafeET.fromstring(
            document,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as error:
        raise ValueError(
            "Somente o DOCTYPE padrão nmaprun é aceito; DTDs e entidades XML são bloqueadas."
        ) from error
    if root.tag != "nmaprun":
        raise ValueError("O documento precisa ter a raiz nmaprun.")
    scan_info = root.find("scaninfo")
    finished = root.find("./runstats/finished")
    protocols = sorted({item.get("protocol") for item in root.findall("scaninfo") if item.get("protocol")})
    hosts = []
    for host in root.findall("host"):
        addresses = {item.get("addrtype", "unknown"): item.get("addr", "")
                     for item in host.findall("address") if item.get("addr")}
        mac_node = next((item for item in host.findall("address")
                         if item.get("addrtype") == "mac"), None)
        addr = addresses.get("ipv4") or addresses.get("ipv6") or "unknown"
        status = host.find("status")
        os_matches = [{"name": match.get("name", ""), "accuracy": int(match.get("accuracy", "0") or 0)}
                      for match in host.findall("./os/osmatch")]
        os_match = max(os_matches, key=lambda item: item["accuracy"], default=None)
        host_item = {
            "address": addr,
            "addresses": addresses,
            "mac": mac_node.get("addr", "") if mac_node is not None else "",
            "vendor": mac_node.get("vendor", "") if mac_node is not None else "",
            "status": status.get("state") if status is not None else "unknown",
            "status_reason": status.get("reason", "") if status is not None else "",
            "hostnames": [item.get("name") for item in host.findall("./hostnames/hostname")
                          if item.get("name")],
            "os": os_match or {"name": "", "accuracy": 0},
            "ports": [],
            "port_counts": {"open": 0, "closed": 0, "filtered": 0},
        }
        for p in host.findall("./ports/port"):
            state = p.find("state")
            svc = p.find("service")
            state_name = state.get("state") if state is not None else "unknown"
            scripts = [{"id": item.get("id", ""), "output": item.get("output", "")}
                       for item in p.findall("script")]
            port = {
                "port": p.get("portid"), "protocol": p.get("protocol"),
                "state": state_name,
                "reason": state.get("reason", "") if state is not None else "",
                "service": svc.get("name") if svc is not None else "unknown",
                "product": svc.get("product") if svc is not None else "",
                "version": svc.get("version") if svc is not None else "",
                "extrainfo": svc.get("extrainfo") if svc is not None else "",
                "method": svc.get("method", "") if svc is not None else "",
                "confidence": int(svc.get("conf", "0") or 0) if svc is not None else 0,
                "cpes": [item.text for item in p.findall("./service/cpe") if item.text],
                "scripts": scripts,
            }
            host_item["ports"].append(port)
            if state_name in host_item["port_counts"]:
                host_item["port_counts"][state_name] += 1
        for extra in host.findall("./ports/extraports"):
            state_name = extra.get("state", "")
            if state_name in host_item["port_counts"]:
                host_item["port_counts"][state_name] += int(extra.get("count", "0") or 0)
        hosts.append(host_item)
    totals = {state: sum(host["port_counts"][state] for host in hosts)
              for state in ("open", "closed", "filtered")}
    return {
        "schema_version": 2,
        "scanner": root.get("scanner", "nmap"),
        "scanner_version": root.get("version", ""),
        "scan_args": root.get("args", ""),
        "scan_type": scan_info.get("type", "") if scan_info is not None else "",
        "protocols": protocols,
        "started_at": root.get("startstr", ""),
        "finished_at": finished.get("timestr", "") if finished is not None else "",
        "duration_seconds": float(finished.get("elapsed", "0") or 0) if finished is not None else 0,
        "exit_status": finished.get("exit", "") if finished is not None else "",
        "port_counts": totals,
        "hosts": hosts,
    }
