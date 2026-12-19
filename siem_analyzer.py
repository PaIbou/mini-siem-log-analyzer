import re
import json
from datetime import datetime, timezone

SEUIL_FORCE_BRUTE = 4
FICHIER_LOGS = "sample_auth.log"
FICHIER_RAPPORT = "security_alerts.json"

motif_echec = re.compile(
    r"^(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
motif_succes = re.compile(
    r"^(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

echecs_par_ip = {}
alertes = []

with open(FICHIER_LOGS, "r", encoding="utf-8") as fichier:
    for ligne in fichier:
        echec = motif_echec.search(ligne)
        if echec:
            ip = echec.group("ip")
            echecs_par_ip[ip] = echecs_par_ip.get(ip, 0) + 1
            continue

        succes = motif_succes.search(ligne)
        if succes:
            ip = succes.group("ip")
            user = succes.group("user")
            date = succes.group("date")
            nb_echecs = echecs_par_ip.get(ip, 0)

            if nb_echecs >= SEUIL_FORCE_BRUTE:
                alerte = {
                    "severite": "CRITICAL",
                    "regle": "INTRUSION_APRES_FORCE_BRUTE",
                    "ip_source": ip,
                    "compte_cible": user,
                    "horodatage": date,
                    "echecs_prealables": nb_echecs
                }
                alertes.append(alerte)
                print(f"[ALERTE CRITIQUE] Intrusion probable ! IP {ip} connectée en '{user}' à {date} après {nb_echecs} échecs.")

for ip, total in echecs_par_ip.items():
    if total >= SEUIL_FORCE_BRUTE:
        alertes.append({
            "severite": "HIGH",
            "regle": "FORCE_BRUTE_SSH",
            "ip_source": ip,
            "tentatives_echouees": total
        })
        print(f"[ALERTE HAUTE] Force brute SSH détectée depuis {ip} ({total} échecs).")

rapport = {
    "genere_le": datetime.now(timezone.utc).isoformat(),
    "fichier_analyse": FICHIER_LOGS,
    "nombre_alertes": len(alertes),
    "alertes": alertes
}

with open(FICHIER_RAPPORT, "w", encoding="utf-8") as sortie:
    json.dump(rapport, sortie, indent=2, ensure_ascii=False)

print(f"\nRapport exporté dans {FICHIER_RAPPORT} ({len(alertes)} alertes).")
