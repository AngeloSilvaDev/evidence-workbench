"""Evidence-first interpretation of structured Nmap results."""
from datetime import datetime, timezone
import re


RISK_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CLEARTEXT_SERVICES = {"telnet", "ftp", "rlogin", "rsh", "rexec"}
ADMIN_SERVICES = {"vnc", "ms-wbt-server", "rdp", "ssh", "winrm"}
DATABASE_SERVICES = {"mysql", "postgresql", "ms-sql-s", "mongodb", "redis"}


def _version(port):
    return " ".join(value for value in
                    (port.get("product"), port.get("version"), port.get("extrainfo")) if value).strip()


def classify_port(host, port):
    service = (port.get("service") or "unknown").lower()
    state = port.get("state") or "unknown"
    evidence = [f"{port.get('protocol', 'unknown')}/{port.get('port', '?')} está {state}"]
    if _version(port):
        evidence.append(f"assinatura de serviço: {_version(port)}")
    if port.get("method"):
        evidence.append(f"método Nmap: {port['method']} (confiança {port.get('confidence', 0)}/10)")

    finding_type = "service_detected"
    risk = "INFO"
    rationale = "Serviço inventariado; uma porta aberta, isoladamente, não comprova vulnerabilidade."
    impact = "A superfície de rede deve ser comparada com a necessidade operacional do ativo."
    recommendation = "Confirme a necessidade do serviço, restrinja o acesso e mantenha o software atualizado."
    validation = "Validar o banner e a configuração com documentação do ativo, sem tentar exploração."

    if state == "open" and service in CLEARTEXT_SERVICES:
        finding_type, risk = "potentially_insecure_configuration", "MEDIUM"
        rationale = "O protocolo normalmente transmite dados ou credenciais sem proteção criptográfica."
        impact = "Credenciais e sessões podem ser observadas ou alteradas por um atacante com acesso ao tráfego."
        recommendation = "Desative o protocolo legado ou migre para uma alternativa criptografada e restrita por ACL."
        validation = "Confirme, em janela autorizada, se autenticação e dados trafegam sem TLS."
    elif state == "open" and service in ADMIN_SERVICES:
        finding_type, risk = "potentially_insecure_configuration", "LOW"
        rationale = "Interface de administração acessível; a exposição não prova autenticação fraca."
        impact = "Aumenta a superfície para tentativas de autenticação e falhas futuras do serviço."
        recommendation = "Restrinja a redes administrativas, exija MFA quando disponível e monitore autenticações."
    elif state == "open" and service in DATABASE_SERVICES:
        finding_type, risk = "potentially_insecure_configuration", "LOW"
        rationale = "Serviço de banco acessível pela rede; o scan não validou autenticação nem autorização."
        impact = "Exposição desnecessária pode facilitar enumeração e tentativas contra credenciais."
        recommendation = "Limite por firewall aos clientes necessários e revise autenticação e criptografia."

    if (state == "open" and service == "ftp"
            and (port.get("product") or "").strip().casefold() == "vsftpd"
            and (port.get("version") or "").strip() == "2.3.4"):
        finding_type, risk = "possible_vulnerability", "HIGH"
        rationale = "O Nmap identificou exatamente vsftpd 2.3.4, versão historicamente associada a distribuição adulterada."
        impact = "Uma instalação afetada pode expor acesso remoto não autorizado."
        recommendation = "Retire o serviço de exposição, valide a origem do pacote e atualize ou reinstale de fonte confiável."
        validation = "Confirme pacote, hash e origem no host; não conclua comprometimento apenas pelo banner."

    vulnerable_scripts = [script for script in port.get("scripts", [])
                          if re.search(r"^\s*(?:state:\s*)?vulnerable\s*:?\s*$",
                                       script.get("output") or "", re.I | re.M)]
    if vulnerable_scripts:
        finding_type, risk = "possible_vulnerability", "HIGH"
        evidence.extend(f"NSE {item.get('id')}: {item.get('output')}" for item in vulnerable_scripts)
        rationale = "Um script NSE retornou indicação de vulnerabilidade; o resultado ainda requer validação independente."
        impact = "O impacto depende da falha indicada pelo script e da configuração real do serviço."
        recommendation = "Revise a saída integral do NSE, versão instalada e boletim oficial do fornecedor."
        validation = "Reproduza somente com procedimento não destrutivo e explicitamente autorizado."

    return {
        "id": f"{host.get('address', 'host')}:{port.get('protocol', '')}:{port.get('port', '')}",
        "host": host.get("address") or "",
        "port": port.get("port") or "",
        "protocol": port.get("protocol") or "",
        "state": state,
        "service": port.get("service") or "unknown",
        "version": _version(port),
        "risk": risk,
        "classification": finding_type,
        "rationale": rationale,
        "impact": impact,
        "evidence": evidence,
        "recommendation": recommendation,
        "validation": validation,
        "references": ["https://nmap.org/book/man-version-detection.html"],
        "cpes": port.get("cpes", []),
        "cves": [],
        "raw": port,
    }


def build_scan_result(parsed, observed_at=None):
    findings = [classify_port(host, port) for host in parsed.get("hosts", [])
                for port in host.get("ports", [])]
    highest = max((item["risk"] for item in findings),
                  key=lambda risk: RISK_ORDER[risk], default="INFO")
    recommendations = []
    for finding in findings:
        if finding["recommendation"] not in recommendations:
            recommendations.append(finding["recommendation"])
    return {
        "schema_version": 1,
        "observed_at": observed_at or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "scan": parsed,
        "findings": findings,
        "risk": highest,
        "recommendations": recommendations,
        "limitations": [
            "Detecção de versão e sistema operacional pode ser imprecisa ou ficar indisponível.",
            "Uma porta aberta não comprova vulnerabilidade.",
            "Nenhum módulo ofensivo foi executado para validar as descobertas.",
            "CVEs não são associados sem fonte e correspondência de versão verificáveis.",
        ],
        "ai_interpretation": "",
    }
