# Compiti del prototipo

| Compito | Descrizione | gp | Pers. | gg | Dipende da | Responsabile | Stato | Branch |
|---|---|---|---|---|---|---|---|---|
| T1 | Architettura generale, stack tecnologico e API | 6 | 2 | 3 | - | Tutti | fatto | main |
| T2 | Backend: autenticazione e caricamento (RF-01..05) | 10 | 1 | 10 | T1 | Luca Vincenzo Tango | in revisione | feat/auth-frontend |
| T3 | Orchestratore sandbox Docker (RF-06, 07, 20..22) | 14 | 2 | 7 | T1 | Davide Paciolla | fatto | feature/orchestratore-docker-lifecycle |
| T4 | Replica del database dal dump (RF-08) | 6 | 1 | 6 | T3 | Davide Paciolla | fatto | feature/orchestratore-docker-lifecycle |
| T5 | Motore SQLi su replica simulata (RF-09..11) | 12 | 1 | 12 | T1 | Jacopo Maggiulli | fatto | feat/sqli-engine |
| T6 | Algoritmo di rischio (RF-17..19) | 8 | 1 | 8 | T1 | Pasquale Caldarazzo | in revisione | feat/risk-algorithm |
| T7 | Telemetria e rilevamento minacce (RF-13..16) | 10 | 1 | 10 | T3 | Davide Paciolla | fatto (RF-14 parziale: connessioni esterne e uscita dal container bloccate ma non segnalate) | feature/orchestratore-telemetry |
| T8 | Frontend e dashboard | 12 | 1 | 12 | T2 | Luca Vincenzo Tango | in revisione | feat/auth-frontend |
| T9 | SQLi sulla replica isolata e prioritizzazione (RF-09..12) | 8 | 2 | 4 | T4, T5 | Jacopo Maggiulli | fatto | feat/sqli-engine |
| T10 | Integrazione dei componenti | 12 | 4 | 3 | T6, T7, T8, T9 | Luca Vincenzo Tango | fatto | feat/web-orchestrator-integration, feat/integrate-sqli |
| T11 | Test di isolamento, SQLi e prestazioni | 12 | 4 | 3 | T10 | Jacopo Maggiulli, Luca Vincenzo Tango | in corso | da decidere |
| T12 | Correzione dei difetti e regressione | 8 | 2 | 4 | T11 | Tutti | in corso | fix/readme-e-pulizia |
| T13 | Manuale utente e documentazione finale | 6 | 2 | 3 | T11 | Tutti | in corso | fix/readme-e-pulizia |
| T14 | Packaging, test di accettazione e prova della demo | 6 | 2 | 3 | T12, T13 | Tutti | da fare | da decidere |