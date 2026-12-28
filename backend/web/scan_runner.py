"""Esecuzione reale di una scansione: collega la Web App ai container Docker e al motore SQLi.

L'unica funzione usata dal resto del progetto è esegui_scansione(), chiamata da
scan_manager.py in un thread separato. Questo file è il "regista": decide l'ordine dei
passi, ma il lavoro lo fanno gli altri.

    orchestrator.py  crea, avvia, ferma ed elimina i container
    telemetry.py     legge CPU, RAM, log e processi e scrive gli eventi nel record
    sqli/engine.py   esegue i 6 test di SQL injection sulla replica del database
    scan_manager.py  trasforma le eccezioni in uno stato e in un messaggio per l'utente
"""

# =====================================================================
# BLOCCO 1 - IMPORT E COSTANTI
# =====================================================================
from __future__ import annotations

import logging
import math
import threading
import time
from pathlib import Path

import psycopg2
from docker.errors import APIError, DockerException
from requests.exceptions import RequestException

from backend.config import Settings
from backend.orchestrator.models import (
    AttackFamily,
    DetectedEvent,
    EnvironmentKind,
    EventKind,
    LogLine,
    OrchestratorError,
)
from backend.orchestrator.orchestrator import DockerOrchestrator, ScanSession
from backend.risk.evaluator import valuta_rischio
from backend.sqli.engine import SqlInjectionEngine
from backend.sqli.history import AttackHistory

log = logging.getLogger(__name__)

# scan_manager.py legge questa costante: con False sparisce l'avviso "dati simulati".
MODALITA_SIMULATA = False

# RU-03: messaggi per l'impiegato. Il dettaglio tecnico va solo nel log del server.
MSG_DOCKER_SPENTO = (
    "Il servizio di analisi non è raggiungibile. "
    "Verificare che Docker Desktop sia avviato e riprovare."
)
MSG_IMMAGINI_ASSENTI = (
    "L'ambiente di analisi non è ancora installato su questo computer. "
    "Contattare l'amministratore del sistema."
)
MSG_ERRORE_DOCKER = "Si è verificato un problema con l'ambiente di analisi. Scansione interrotta."
MSG_ERRORE_DB_CONNESSIONE = (
    "Impossibile collegarsi alla replica del database per i test SQL injection. "
    "Verificare che la piattaforma sia avviata nell'ambiente Docker."
)

# TODO(T6/T10): sostituire con backend/risk/ (i pesi qui sono provvisori)
# Peso w da 0 a 10: quanto è grave UN evento di quel tipo.
PESI_PROVVISORI = {
    EventKind.LOG_RESOURCE_ANOMALY: 3,
    EventKind.UNEXPECTED_PROCESS: 5,
    EventKind.ACTIVE_CONTENT: 6,
}

# Pesi provvisori dalla Tabella 8 per le 6 famiglie SQLi (da spostare in backend/risk/ in T6).
PESI_SQLI_PROVVISORI = {
    AttackFamily.STACKED_QUERIES: 10,
    AttackFamily.UNION_BASED: 8,
    AttackFamily.ERROR_BASED: 8,
    AttackFamily.INLINE_QUERIES: 7,
    AttackFamily.BOOLEAN_BLIND: 6,
    AttackFamily.TIME_BLIND: 5,
}

# Tempo lasciato ai monitor per consegnare le ultime righe di log (vedi blocco 4).
ATTESA_ULTIMI_LOG = 1.0


# =====================================================================
# BLOCCO 2 - COMPONENTI CONDIVISI (ORCHESTRATORE E STORICO SQLi)
# =====================================================================
_orchestratore: DockerOrchestrator | None = None
_lock_orchestratore = threading.Lock()

# Un'unica istanza di AttackHistory per tutto il processo: il suo Lock interno garantisce
# aggiornamenti atomici anche con più scansioni parallele (RF-11, RF-12, RNF-05).
_storico_sqli: AttackHistory | None = None
_lock_storico = threading.Lock()


def _ottieni_orchestratore(settings: Settings) -> DockerOrchestrator:
    """Restituisce l'unico orchestratore, creandolo alla prima scansione."""
    global _orchestratore
    with _lock_orchestratore:
        if _orchestratore is None:
            try:
                nuovo = DockerOrchestrator(settings)
            except (DockerException, RequestException) as exc:
                log.error("Docker non raggiungibile: %s", exc)
                raise OrchestratorError(str(exc), user_message=MSG_DOCKER_SPENTO) from exc
            _verifica_docker_attivo(nuovo)
            try:
                nuovo.ensure_images()
            except (OrchestratorError, APIError) as exc:
                log.error("Immagini Docker non disponibili: %s", exc)
                raise OrchestratorError(str(exc), user_message=MSG_IMMAGINI_ASSENTI) from exc
            except (DockerException, RequestException) as exc:
                log.error("Docker non raggiungibile: %s", exc)
                raise OrchestratorError(str(exc), user_message=MSG_DOCKER_SPENTO) from exc
            _orchestratore = nuovo
        return _orchestratore


def _ottieni_motore_sqli(settings: Settings) -> SqlInjectionEngine:
    """Restituisce il motore SQLi collegato allo storico persistente condiviso."""
    global _storico_sqli
    with _lock_storico:
        if _storico_sqli is None:
            percorso_storico = Path(settings.work_dir) / "sqli_history.json"
            _storico_sqli = AttackHistory(percorso_storico)
    return SqlInjectionEngine(history=_storico_sqli)


def _verifica_docker_attivo(orchestratore: DockerOrchestrator) -> None:
    """Controlla che Docker risponda ancora: può essere stato chiuso dopo la prima scansione."""
    try:
        orchestratore.client.ping()
    except Exception as exc:
        log.error("Docker non risponde: %s", exc)
        raise OrchestratorError(str(exc), user_message=MSG_DOCKER_SPENTO) from exc


# =====================================================================
# BLOCCO 3 - FUNZIONE PRINCIPALE
# =====================================================================
def esegui_scansione(
    record, file_path: Path | None, dump_path: Path | None, settings: Settings
) -> dict:
    """Esegue una scansione reale e restituisce il verdetto."""
    orchestratore = _ottieni_orchestratore(settings)
    _verifica_docker_attivo(orchestratore)

    try:
        # Il "with" fa partire il limite di 600 s (RF-21) e, comunque vada a finire, elimina
        # container, reti e cartella di lavoro (RF-20).
        with orchestratore.session(record.scan_id, record) as session:
            if file_path is not None:
                _analizza_file(session, record, file_path)
            if dump_path is not None:
                _analizza_dump(session, record, dump_path)
    except (DockerException, RequestException) as exc:
        log.exception("Errore Docker nella scansione %s", record.scan_id)
        raise OrchestratorError(str(exc), user_message=MSG_ERRORE_DOCKER) from exc

    # Fuori dal "with" i monitor sono fermi: l'elenco degli eventi è definitivo.
    return valuta_rischio(record.eventi_rilevati())


# =====================================================================
# BLOCCO 4 - ANALISI DEL FILE (RF-06, RF-07)
# =====================================================================
def _analizza_file(session: ScanSession, record, file_path: Path) -> None:
    ambiente = EnvironmentKind.FILE_SANDBOX
    _scrivi_log(record, ambiente, f"Avvio sandbox isolata per {file_path.name}")

    env_file = session.start_file_sandbox(file_path, original_name=file_path.name)
    esito_file = session.observe_file(env_file)

    # Lascia ai monitor il tempo di consegnare le ultime righe di log prima della chiusura.
    session.wait(ATTESA_ULTIMI_LOG)

    codice = esito_file["exit_code"]
    if codice == 0:
        descrizione = "la sandbox si è chiusa regolarmente"
    else:
        descrizione = "la sandbox è stata fermata alla fine del tempo di osservazione"
    _scrivi_log(
        record,
        ambiente,
        f"Analisi del file terminata dopo {esito_file['duration']:.0f} secondi: "
        f"{descrizione} (codice {codice})",
    )


# =====================================================================
# BLOCCO 5 - REPLICA DEL DATABASE E TEST SQL INJECTION (RF-08..12)
# =====================================================================
def _analizza_dump(session: ScanSession, record, dump_path: Path) -> None:
    ambiente = EnvironmentKind.DB_REPLICA
    _scrivi_log(record, ambiente, f"Avvio replica PostgreSQL isolata per {dump_path.name}")

    # Ritorna solo quando il dump è stato caricato e il database accetta connessioni.
    env_db, conn = session.start_db_replica(dump_path)
    session.ensure_alive(env_db)

    _scrivi_log(
        record,
        ambiente,
        "Replica database pronta: avvio test SQL injection sulle 6 famiglie (RF-09)",
    )

    motore = _ottieni_motore_sqli(session.settings)
    try:
        # RF-09..12: esegue i payload in ordine prioritario; controlla RF-21 e RF-22 tra un test e l'altro.
        eventi_sqli = motore.run(conn, session, env_db)
    except psycopg2.Error as exc:
        # Se la replica è caduta mentre il motore provava a connettersi, prevale RF-22.
        session.ensure_alive(env_db)
        if not session.settings.self_container:
            log.error(
                "Connessione alla replica fallita (%s): TWINSHELL_SELF_CONTAINER è vuoto. "
                "Avvia il backend in Docker con 'docker compose up'.",
                exc,
            )
        else:
            log.error("Errore connessione PostgreSQL nella scansione %s: %s", record.scan_id, exc)
        raise OrchestratorError(str(exc), user_message=MSG_ERRORE_DB_CONNESSIONE) from exc

    for evento in eventi_sqli:
        record.add_event(evento)
        _scrivi_log(record, ambiente, f"SQLi confermata: {evento.detail}")

    _scrivi_log(
        record,
        ambiente,
        f"Test SQL injection terminati: {len(eventi_sqli)} vulnerabilità confermate.",
    )


# =====================================================================
# BLOCCO 6 - VERDETTO PROVVISORIO SUGLI EVENTI REALI (RF-18)
# =====================================================================
# TODO(T6/T10): sostituire con backend/risk/, mantenendo le chiavi del dizionario.
def _peso_evento(evento: DetectedEvent) -> int:
    if evento.kind == EventKind.SQL_INJECTION:
        return PESI_SQLI_PROVVISORI.get(evento.family, 6)
    return PESI_PROVVISORI.get(evento.kind, 5)


def _componi_verdetto(eventi: list[DetectedEvent]) -> dict:
    """Trasforma gli eventi di sandbox e SQLi nel dizionario mostrato dalla pagina web."""
    punteggio = calcola_punteggio([_peso_evento(evento) for evento in eventi])
    return {
        "score": punteggio,
        "level": calcola_fascia(punteggio),
        "threats": [f"{e.kind.value} ({e.area}): {e.detail}" for e in eventi],
    }


def calcola_punteggio(pesi: list[int]) -> int:
    """Formula del progetto: R = round(100 * (1 - prod(1 - w/10)))."""
    return round(100 * (1 - math.prod(1 - w / 10 for w in pesi)))


def calcola_fascia(punteggio: int) -> str:
    """RF-18: Basso 0-39, Medio 40-69, Alto 70-100."""
    if punteggio >= 70:
        return "Alto"
    if punteggio >= 40:
        return "Medio"
    return "Basso"


# =====================================================================
# BLOCCO 7 - FUNZIONE DI SUPPORTO
# =====================================================================
def _scrivi_log(record, ambiente: EnvironmentKind, testo: str) -> None:
    """Aggiunge una riga ai log della pagina, con lo stesso prefisso usato da run.py."""
    record.add_log(LogLine(time.time(), ambiente.value, f"[twinshell] {testo}"))