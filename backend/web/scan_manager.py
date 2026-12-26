"""Gestione delle scansioni in background.

Una scansione può durare minuti: se la eseguisse la richiesta HTTP, il browser resterebbe
bloccato in attesa. Ogni scansione gira quindi in un thread separato.

    ScanRecord    dati di UNA scansione: il thread li scrive, la pagina web li legge
    ScanManager   avvia le scansioni, ne limita il numero (RNF-05) e le ritrova

Che cosa succede durante l'analisi lo decide solo scan_runner.py. Le scansioni restano in
memoria: se il server si riavvia, l'elenco riparte vuoto.
"""
from __future__ import annotations

import logging
import shutil
import threading
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path

from backend.config import Settings
from backend.orchestrator.models import (
    CapacityExceeded,
    DetectedEvent,
    LogLine,
    OrchestratorError,
    ScanStatus,
    ScanTimeout,
    TelemetrySample,
)
from backend.web.scan_runner import MODALITA_SIMULATA, esegui_scansione

log = logging.getLogger(__name__)

RIGHE_LOG_MOSTRATE = 25
STATI_ATTIVI = (ScanStatus.QUEUED, ScanStatus.RUNNING)
# RU-03: l'impiegato legge parole comprensibili, non i nomi interni degli stati.
NOMI_STATI = {
    ScanStatus.QUEUED: "In attesa",
    ScanStatus.RUNNING: "In corso",
    ScanStatus.COMPLETED: "Completata",
    ScanStatus.FAILED: "Interrotta",
    ScanStatus.TIMED_OUT: "Tempo scaduto",
}


class ScanRecord:
    """Dati di una scansione.

    add_sample(), add_log() e add_event() hanno nomi e parametri del contratto TelemetrySink
    di telemetry.py: in T10 i monitor dei container potranno scrivere direttamente qui.

    Più thread usano lo stesso oggetto: il Lock garantisce che la pagina non legga mai dati
    aggiornati a metà, per esempio lo stato "Completata" ma ancora senza verdetto.
    """

    def __init__(self, owner_id: str, filenames: list[str], settings: Settings):
        # Un UUID casuale non si può indovinare, a differenza di 1, 2, 3...
        self.scan_id = str(uuid.uuid4())
        self.owner_id = owner_id
        self.filenames = filenames
        self.status = ScanStatus.QUEUED
        self.created_at = time.time()
        self.completed_at: float | None = None
        self.error_message: str | None = None
        self.report: dict | None = None
        self.is_simulated = MODALITA_SIMULATA

        # deque(maxlen=N) scarta da sola il dato più vecchio: un malware che scrive log
        # all'infinito non può esaurire la memoria del server.
        self._samples: deque[TelemetrySample] = deque(maxlen=settings.telemetry_buffer_size)
        self._logs: deque[LogLine] = deque(maxlen=settings.log_buffer_size)
        self._events: deque[DetectedEvent] = deque(maxlen=settings.log_buffer_size)
        self._lock = threading.Lock()

    # --- Contratto TelemetrySink ---
    def add_sample(self, sample: TelemetrySample) -> None:
        with self._lock:
            self._samples.append(sample)

    def add_log(self, line: LogLine) -> None:
        with self._lock:
            self._logs.append(line)

    def add_event(self, event: DetectedEvent) -> None:
        with self._lock:
            self._events.append(event)

    def eventi_rilevati(self) -> list[DetectedEvent]:
        """Copia degli eventi ricevuti: servono a scan_runner.py per comporre il verdetto."""
        with self._lock:
            return list(self._events)

    # --- Cambi di stato, usati solo da ScanManager ---
    def segna_in_corso(self) -> None:
        with self._lock:
            self.status = ScanStatus.RUNNING

    def concludi(
        self, status: ScanStatus, report: dict | None = None, error_message: str | None = None
    ) -> None:
        with self._lock:
            self.status = status
            self.report = report
            self.error_message = error_message
            self.completed_at = time.time()

    # --- Lettura per le pagine web ---
    def snapshot(self) -> dict:
        """Fotografa la scansione in un dizionario semplice, pronto per Jinja2."""
        with self._lock:
            # Nota per T10: con sandbox e replica attive insieme, questo è l'ultimo campione
            # arrivato, che può appartenere all'una o all'altra.
            ultimo = self._samples[-1] if self._samples else None
            righe = list(self._logs)[-RIGHE_LOG_MOSTRATE:]
            return {
                "scan_id": self.scan_id,
                "filenames": list(self.filenames),
                "status": self.status.value,  # Per scegliere la classe CSS del badge
                "status_label": NOMI_STATI[self.status],
                "is_active": self.status in STATI_ATTIVI,
                "is_simulated": self.is_simulated,
                "started_at": f"{datetime.fromtimestamp(self.created_at):%d/%m/%Y %H:%M:%S}",
                # None vuol dire "nessun dato ancora": è diverso da un consumo dello 0%.
                "cpu_percent": round(ultimo.cpu_percent, 1) if ultimo else None,
                "ram_percent": round(ultimo.memory_percent, 1) if ultimo else None,
                "logs": [
                    f"{datetime.fromtimestamp(riga.timestamp):%H:%M:%S}  {riga.text}"
                    for riga in righe
                ],
                "report": self.report,
                "error_message": self.error_message,
            }


class ScanManager:
    """Avvia le scansioni e le conserva. In tutta l'applicazione ne esiste uno solo."""

    def __init__(self, settings: Settings):
        self._settings = settings
        self._scansioni: dict[str, ScanRecord] = {}
        self._attive = 0
        # Flask gestisce più richieste insieme: senza Lock, due utenti potrebbero leggere
        # entrambi "4 attive" e avviare la quinta e la sesta scansione.
        self._lock = threading.Lock()

    def avvia_scansione(
        self,
        owner_id: str,
        cartella_scansione: Path,
        file_path: Path | None,
        dump_path: Path | None,
        filenames: list[str],
    ) -> ScanRecord:
        """Avvia la scansione e restituisce subito il record, senza aspettare la fine.

        Solleva CapacityExceeded se ci sono già troppe scansioni in corso (RNF-05). In quel
        caso la cartella dei file resta a chi ha chiamato, che deve eliminarla.
        """
        record = ScanRecord(owner_id, filenames, self._settings)
        thread = threading.Thread(
            target=self._esegui_in_background,
            args=(record, cartella_scansione, file_path, dump_path),
            name=f"scansione-{record.scan_id}",
            daemon=True,  # Una scansione in corso non impedisce di spegnere il server.
        )
        # Controllo, avvio e conteggio sono un'operazione unica. Se start() fallisse, il
        # contatore non sarebbe ancora cambiato e nessun posto resterebbe occupato per sempre.
        with self._lock:
            if self._attive >= self._settings.max_concurrent_scans:
                raise CapacityExceeded()
            thread.start()
            self._attive += 1
            self._scansioni[record.scan_id] = record
        return record

    def _esegui_in_background(
        self,
        record: ScanRecord,
        cartella_scansione: Path,
        file_path: Path | None,
        dump_path: Path | None,
    ) -> None:
        """Codice eseguito dal thread: qualunque cosa accada, la scansione si conclude."""
        try:
            record.segna_in_corso()
            report = esegui_scansione(record, file_path, dump_path, self._settings)
            record.concludi(ScanStatus.COMPLETED, report=report)
        except OrchestratorError as exc:
            # Errori previsti (RF-21, RF-22): hanno già un messaggio adatto all'utente (RU-03).
            log.warning("Scansione %s interrotta: %s", record.scan_id, exc)
            scaduta = isinstance(exc, ScanTimeout)
            stato = ScanStatus.TIMED_OUT if scaduta else ScanStatus.FAILED
            record.concludi(stato, error_message=exc.user_message)
        except Exception:
            # Errore imprevisto: il dettaglio va nel log, perché mostrerebbe all'utente
            # informazioni interne del server. A lui arriva il messaggio generico.
            log.exception("Errore imprevisto nella scansione %s", record.scan_id)
            record.concludi(ScanStatus.FAILED, error_message=OrchestratorError.user_message)
        finally:
            # finally viene eseguito sia in caso di successo sia in caso di errore.
            with self._lock:
                self._attive -= 1
            # RF-20: i file caricati non devono restare sul server.
            shutil.rmtree(cartella_scansione, ignore_errors=True)
            if cartella_scansione.exists():
                # ignore_errors nasconde i problemi (su Windows, un file ancora aperto):
                # almeno nel log deve restare traccia di un file sospetto non eliminato.
                log.warning("Cartella non eliminata del tutto: %s", cartella_scansione)

    def ottieni(self, scan_id: str, owner_id: str) -> ScanRecord | None:
        """Restituisce la scansione solo al suo proprietario (RF-01).

        None vale sia per "non esiste" sia per "è di un altro": distinguere i due casi
        confermerebbe a un estraneo che quella scansione esiste.
        """
        with self._lock:
            record = self._scansioni.get(scan_id)
        if record is None or record.owner_id != owner_id:
            return None
        return record

    def elenco_utente(self, owner_id: str) -> list[ScanRecord]:
        """Scansioni dell'utente, dalla più recente."""
        with self._lock:
            sue = [r for r in self._scansioni.values() if r.owner_id == owner_id]
        # Un dizionario conserva l'ordine di inserimento: basta rovesciarlo.
        return sue[::-1]