# =====================================================================
# STUB DI TEST TEMPORANEO — DA SOSTITUIRE IN T10 (INTEGRAZIONE REALE)
# =====================================================================
"""Scansione simulata: serve a provare la Web App prima che Docker e SQLi siano pronti.

Nessun container viene avviato e i file caricati non vengono né aperti né eseguiti: si
guarda solo il loro NOME. L'unica funzione usata dal resto del progetto è
esegui_scansione(), chiamata da scan_manager.py.
"""

# TODO(T10) - ISTRUZIONI DI SOSTITUZIONE:
#   1. DockerOrchestrator: sostituire il ciclo su PASSI_DEMO con la creazione degli ambienti
#      isolati, passando "record" ai monitor come TelemetrySink. I container vanno rimossi in
#      un blocco "finally". Prima, orchestrator.py e telemetry.py devono usare import con il
#      prefisso "backend.": senza, Python caricherebbe models.py due volte e scan_manager.py
#      non riconoscerebbe le eccezioni dell'orchestratore.
#   2. SqlInjectionEngine: sostituire crea_eventi_demo() con le vulnerabilità trovate davvero
#      sulla replica del database. Gli eventi della sandbox li invieranno i monitor.
#   3. RiskEvaluator: sostituire PESI_DEMO, calcola_punteggio() e calcola_fascia(), partendo
#      dagli eventi reali letti con record.eventi_rilevati(). Il dizionario restituito
#      deve mantenere le chiavi "score", "level" e "threats".
#   4. Impostare MODALITA_SIMULATA = False (l'avviso nella pagina sparisce da solo) ed
#      eliminare le costanti e le funzioni rimaste con "demo" nel nome.
from __future__ import annotations

import math
import time
from pathlib import Path

from backend.config import Settings
from backend.orchestrator.models import (
    DetectedEvent,
    EnvironmentKind,
    EventKind,
    LogLine,
    TelemetrySample,
)

# Finché vale True, la pagina della scansione avvisa che i dati sono finti.
MODALITA_SIMULATA = True

# --- DATI INVENTATI PER LA DIMOSTRAZIONE ---
# Un passo al secondo: CPU %, RAM %, messaggio di log. Le percentuali restano sotto il 90%,
# perché oltre quella soglia il sistema reale segnalerebbe un'anomalia (RF-15).
PASSI_DEMO = [
    (8.0, 12.0, "Avvio della prova: nessun container reale viene creato"),
    (35.0, 24.0, "Preparazione dell'ambiente isolato"),
    (62.0, 41.0, "Analisi in corso"),
    (71.0, 48.0, "Controllo dei comportamenti sospetti"),
    (44.0, 39.0, "Raccolta dei risultati"),
    (10.0, 15.0, "Prova terminata"),
]
PASSO_DEGLI_EVENTI = 4

# Parole cercate nel nome dei file e peso w (da 0 a 10) della minaccia finta.
# I pesi sono scelti per poter vedere sia la fascia Medio sia la fascia Alto.
PESI_DEMO = {"test": 5, "vuln": 6, "malware": 8}


def esegui_scansione(
    record, file_path: Path | None, dump_path: Path | None, settings: Settings
) -> dict:
    """Esegue una scansione e restituisce il verdetto. In T10 cambia solo il contenuto.

    Parametri:
        record: riceve i dati in diretta con add_sample(), add_log() e add_event(), i tre
            metodi del contratto TelemetrySink. Con eventi_rilevati() si rileggono gli eventi.
        file_path, dump_path: i file salvati sul server; None se l'utente non l'ha caricato.
        settings: limiti e intervalli decisi in config.py.

    Restituisce {"score": 0-100, "level": "Basso" | "Medio" | "Alto", "threats": [testi]}.

    Per segnalare un problema deve sollevare un'eccezione di tipo OrchestratorError (per
    esempio ScanTimeout): scan_manager.py la trasforma in un messaggio per l'utente.

    DA SOSTITUIRE IN T10: tutto il corpo, seguendo le istruzioni in cima al file.
    """
    tipo = EnvironmentKind.FILE_SANDBOX if file_path else EnvironmentKind.DB_REPLICA
    ambiente = tipo.value
    eventi, pesi = crea_eventi_demo(file_path, dump_path)

    for numero, (cpu, ram, messaggio) in enumerate(PASSI_DEMO, start=1):
        record.add_sample(
            TelemetrySample(
                timestamp=time.time(),
                environment=ambiente,
                cpu_percent=cpu,
                memory_bytes=int(settings.sandbox_memory_bytes * ram / 100),
                memory_limit_bytes=settings.sandbox_memory_bytes,
            )
        )
        scrivi_log_demo(record, ambiente, f"Passo {numero}/{len(PASSI_DEMO)}: {messaggio}")

        if numero == PASSO_DEGLI_EVENTI:
            for evento in eventi:
                record.add_event(evento)
                scrivi_log_demo(record, ambiente, f"Evento: {evento.kind.value}")

        # RNF-07: un campione al secondo, come farà la telemetria reale.
        time.sleep(settings.telemetry_interval_seconds)

    punteggio = calcola_punteggio(pesi)
    return {
        "score": punteggio,
        "level": calcola_fascia(punteggio),
        "threats": [
            f"{e.kind.value} ({e.area}): {e.detail}" for e in record.eventi_rilevati()
        ],
    }


# --- FUNZIONI DI SUPPORTO DELLO STUB ---
def scrivi_log_demo(record, ambiente: str, testo: str) -> None:
    # Il prefisso evita che qualcuno scambi queste righe per i log di un container vero.
    record.add_log(LogLine(time.time(), ambiente, f"[SIMULAZIONE] {testo}"))


def crea_eventi_demo(
    file_path: Path | None, dump_path: Path | None
) -> tuple[list[DetectedEvent], list[int]]:
    """Crea al massimo un evento finto per file, in base alle parole nel nome."""
    da_controllare = [
        (file_path, "File", EventKind.UNEXPECTED_PROCESS),
        (dump_path, "Database", EventKind.LOG_RESOURCE_ANOMALY),
    ]
    eventi = []
    pesi = []
    for percorso, area, tipo in da_controllare:
        if percorso is None:
            continue
        nome = percorso.name.lower()
        pesi_trovati = [peso for parola, peso in PESI_DEMO.items() if parola in nome]
        if pesi_trovati:
            eventi.append(DetectedEvent(tipo, area, f"evento simulato per {percorso.name}"))
            pesi.append(max(pesi_trovati))  # Con più parole conta solo la più grave.
    return eventi, pesi


def calcola_punteggio(pesi: list[int]) -> int:
    """Formula del progetto: R = round(100 * (1 - prod(1 - w/10))).

    Ogni minaccia avvicina il punteggio a 100 senza mai superarlo. Senza minacce il prodotto
    vale 1, quindi R = 0.
    """
    return round(100 * (1 - math.prod(1 - w / 10 for w in pesi)))


def calcola_fascia(punteggio: int) -> str:
    """RF-18: Basso 0-39, Medio 40-69, Alto 70-100."""
    if punteggio >= 70:
        return "Alto"
    if punteggio >= 40:
        return "Medio"
    return "Basso"