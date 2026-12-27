"""Esecuzione reale di una scansione: collega la Web App ai container Docker.

L'unica funzione usata dal resto del progetto è esegui_scansione(), chiamata da
scan_manager.py in un thread separato. Questo file è il "regista": decide l'ordine dei
passi, ma il lavoro lo fanno gli altri.

    orchestrator.py  crea, avvia, ferma ed elimina i container
    telemetry.py     legge CPU, RAM, log e processi e scrive gli eventi nel record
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

from docker.errors import APIError, DockerException
from requests.exceptions import RequestException

from backend.config import Settings
from backend.orchestrator.models import (
    DetectedEvent,
    EnvironmentKind,
    EventKind,
    LogLine,
    OrchestratorError,
)
from backend.orchestrator.orchestrator import DockerOrchestrator, ScanSession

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

# TODO(T6/T10): sostituire con backend/risk/ (i pesi qui sono provvisori)
# Peso w da 0 a 10: quanto è grave UN evento di quel tipo.
PESI_PROVVISORI = {
    # Da solo porta a 30 (Basso): anche un file innocuo può usare molta CPU.
    EventKind.LOG_RESOURCE_ANOMALY: 3,
    # Da solo porta a 50 (Medio): il file ha avviato un altro programma.
    EventKind.UNEXPECTED_PROCESS: 5,
    # Da solo porta a 60 (Medio): macro o JavaScript sono sospetti, ma a volte legittimi.
    EventKind.ACTIVE_CONTENT: 6,
}

# Tempo lasciato ai monitor per consegnare le ultime righe di log (vedi blocco 4).
ATTESA_ULTIMI_LOG = 1.0


# =====================================================================
# BLOCCO 2 - ORCHESTRATORE CONDIVISO, CREATO SOLO QUANDO SERVE
# =====================================================================
# Creato all'import, impedirebbe a Flask di partire quando Docker è spento.
_orchestratore: DockerOrchestrator | None = None
# Due scansioni possono partire insieme: senza Lock creerebbero due orchestratori.
_lock_orchestratore = threading.Lock()


def _ottieni_orchestratore(settings: Settings) -> DockerOrchestrator:
    """Restituisce l'unico orchestratore, creandolo alla prima scansione.

    Viene conservato solo se ensure_images() riesce: se Docker è spento o manca
    un'immagine, la scansione successiva riprova da capo senza riavviare Flask.
    """
    global _orchestratore
    with _lock_orchestratore:
        if _orchestratore is None:
            try:
                nuovo = DockerOrchestrator(settings)
                nuovo.ensure_images()
            except (OrchestratorError, APIError) as exc:
                # Docker risponde, ma un'immagine manca o non si riesce a scaricare.
                log.error("Immagini Docker non disponibili: %s", exc)
                raise OrchestratorError(str(exc), user_message=MSG_IMMAGINI_ASSENTI) from exc
            except DockerException as exc:
                log.error("Docker non raggiungibile: %s", exc)
                raise OrchestratorError(str(exc), user_message=MSG_DOCKER_SPENTO) from exc
            _orchestratore = nuovo
        return _orchestratore


def _verifica_docker_attivo(orchestratore: DockerOrchestrator) -> None:
    """Controlla che Docker risponda ancora: può essere stato chiuso dopo la prima scansione."""
    try:
        orchestratore.client.ping()
    except Exception as exc:
        # "except Exception" è voluto: a Docker spento il tipo di errore cambia tra Windows
        # e Linux. Qui dentro c'è solo ping(), quindi non può nascondere altri problemi.
        log.error("Docker non risponde: %s", exc)
        raise OrchestratorError(str(exc), user_message=MSG_DOCKER_SPENTO) from exc


# =====================================================================
# BLOCCO 3 - FUNZIONE PRINCIPALE
# =====================================================================
def esegui_scansione(
    record, file_path: Path | None, dump_path: Path | None, settings: Settings
) -> dict:
    """Esegue una scansione reale e restituisce il verdetto.

    Parametri:
        record: lo ScanRecord. Rispetta il contratto TelemetrySink, quindi i monitor dei
            container ci scrivono direttamente campioni, log ed eventi.
        file_path, dump_path: i file salvati sul server; None se l'utente non l'ha caricato.
        settings: limiti e intervalli decisi in config.py.

    Restituisce {"score": 0-100, "level": "Basso" | "Medio" | "Alto", "threats": [testi]}.
    """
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
        # RequestException: Docker è stato chiuso a metà scansione.
        # ScanTimeout ed EnvironmentCrashed non passano di qui: sono OrchestratorError e
        # arrivano intatte a scan_manager.py, che le sa già gestire (RF-21, RF-22).
        log.exception("Errore Docker nella scansione %s", record.scan_id)
        raise OrchestratorError(str(exc), user_message=MSG_ERRORE_DOCKER) from exc

    # Fuori dal "with" i monitor sono fermi: l'elenco degli eventi è definitivo.
    return _componi_verdetto(record.eventi_rilevati())


# =====================================================================
# BLOCCO 4 - ANALISI DEL FILE (RF-06, RF-07)
# =====================================================================
def _analizza_file(session: ScanSession, record, file_path: Path) -> None:
    ambiente = EnvironmentKind.FILE_SANDBOX
    _scrivi_log(record, ambiente, f"Avvio sandbox isolata per {file_path.name}")

    env_file = session.start_file_sandbox(file_path, original_name=file_path.name)
    esito_file = session.observe_file(env_file)

    # Un documento si controlla in pochi istanti e il risultato è nelle ultime righe di log,
    # che un altro thread sta ancora leggendo. Uscendo subito, il monitor verrebbe fermato e
    # un "SOSPETTO" potrebbe andare perso. session.wait() rispetta il limite di RF-21.
    session.wait(ATTESA_ULTIMI_LOG)

    # Il codice è quello della SANDBOX, non del file: quello del file lo scrive run.py.
    codice = esito_file["exit_code"]
    if codice == 0:
        descrizione = "la sandbox si è chiusa regolarmente"
    else:
        # Un guasto avrebbe già sollevato EnvironmentCrashed: resta solo il nostro arresto.
        descrizione = "la sandbox è stata fermata alla fine del tempo di osservazione"
    _scrivi_log(
        record,
        ambiente,
        f"Analisi del file terminata dopo {esito_file['duration']:.0f} secondi: "
        f"{descrizione} (codice {codice})",
    )


# =====================================================================
# BLOCCO 5 - REPLICA DEL DATABASE (RF-08)
# =====================================================================
def _analizza_dump(session: ScanSession, record, dump_path: Path) -> None:
    ambiente = EnvironmentKind.DB_REPLICA
    _scrivi_log(record, ambiente, f"Avvio replica PostgreSQL isolata per {dump_path.name}")

    # Ritorna solo quando il dump è stato caricato e il database accetta connessioni.
    env_db, conn = session.start_db_replica(dump_path)
    session.ensure_alive(env_db)

    # -----------------------------------------------------------------
    # TODO(T10 - SQLi): collegare QUI il motore, quando esisterà backend/sqli/.
    #   1. In cima al file: from backend.sqli... import SqlInjectionEngine
    #   2. Qui, al posto del messaggio qui sotto, creare il motore passandogli:
    #        conn     indirizzo, porta, utente e password della replica
    #                 (non scriverlo mai nei log: contiene la password)
    #        session  da usare tra un test e l'altro: session.ensure_alive(env_db) si
    #                 interrompe se scadono i 600 s (RF-21) o se la replica cade (RF-22)
    #   3. Per ogni vulnerabilità trovata: record.add_event(DetectedEvent(...)), con un nuovo
    #      EventKind da aggiungere in models.py e il suo peso nel calcolo del rischio.
    #   Il motore deve lavorare qui, dentro il "with": appena si esce la replica è eliminata.
    #   Attenzione: conn.host è un nome valido solo nella rete interna di Docker. Con Flask
    #   avviato direttamente da Windows (SELF_CONTAINER vuoto) non è raggiungibile.
    # -----------------------------------------------------------------
    # Senza questo avviso, un punteggio 0 sembrerebbe "nessuna SQL injection trovata".
    _scrivi_log(
        record,
        ambiente,
        "Replica database pronta e dump caricato; motore SQLi non ancora collegato "
        "(nessun test di injection eseguito).",
    )


# =====================================================================
# BLOCCO 6 - VERDETTO PROVVISORIO SUGLI EVENTI REALI (RF-18)
# =====================================================================
# TODO(T6/T10): sostituire con backend/risk/, mantenendo le chiavi del dizionario.
def _componi_verdetto(eventi: list[DetectedEvent]) -> dict:
    """Trasforma gli eventi dei monitor nel dizionario mostrato dalla pagina web."""
    punteggio = calcola_punteggio([PESI_PROVVISORI[evento.kind] for evento in eventi])
    return {
        "score": punteggio,
        "level": calcola_fascia(punteggio),
        "threats": [f"{e.kind.value} ({e.area}): {e.detail}" for e in eventi],
    }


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


# =====================================================================
# BLOCCO 7 - FUNZIONE DI SUPPORTO
# =====================================================================
def _scrivi_log(record, ambiente: EnvironmentKind, testo: str) -> None:
    """Aggiunge una riga ai log della pagina, con lo stesso prefisso usato da run.py."""
    record.add_log(LogLine(time.time(), ambiente.value, f"[twinshell] {testo}"))
