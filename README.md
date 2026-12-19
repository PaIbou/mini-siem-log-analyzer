# Mini-SIEM Log Analyzer (Python)

Analyseur de journaux de sécurité Linux (`auth.log`) conçu pour simuler la détection et la corrélation d'incidents au sein d'un **SOC (Security Operations Center)**.

## Fonctionnement
1. **Parsing Regex (`re`) :** Extraction de l'horodatage, du compte ciblé et de l'adresse IP source à partir des événements SSH (`Failed password` / `Accepted`).
2. **Détection de force brute (`HIGH`) :** Suivi par dictionnaire des tentatives échouées par adresse IP et déclenchement d'alerte au-delà du seuil configuré.
3. **Corrélation d'intrusion (`CRITICAL`) :** Détection d'une authentification réussie provenant d'une adresse IP ayant préalablement dépassé le seuil d'échecs.
4. **Export SIEM (`security_alerts.json`) :** Génération d'un rapport structuré en JSON prêt à être ingéré par un outil de supervision ou un tableau de bord.

## Exécution
```bash
python siem_analyzer.py
```

## Auteur
**Ibrahima Kanté** — Master en Réseaux et Systèmes  
[GitHub](https://github.com) | [LinkedIn](https://linkedin.com)
