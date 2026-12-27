#STORICO DEGLI ATTACCHI E PRIORITIZZAZIONE (RF-11, RF-12)
#
#Dopo ogni test il motore registra qui com'e' andata (RF-11); prima di ogni nuova
#sessione chiede a questo file in quale ordine provare le famiglie (RF-12).
#
#L'idea (ripresa da TPSQLi nello stato dell'arte) e' semplice: le famiglie che in
#passato hanno avuto piu' successo vengono provate per prime, cosi' le vulnerabilita'
#emergono prima e si risparmia tempo.
#
#Lo storico e' un dato PERSISTENTE (nel documento e' un ILF): deve sopravvivere alla
#singola scansione, altrimenti la prioritizzazione ripartirebbe ogni volta da zero.
#Per il prototipo lo teniamo in un piccolo file JSON; e' sufficiente perche'
#l'applicazione gira in un solo processo (cfr. scan_manager.py).

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from backend.orchestrator.models import AttackFamily
from backend.sqli.payloads import DEFAULT_ORDER

log = logging.getLogger(__name__)

#Percorso di default dello storico. NON sta nella cartella di lavoro della scansione,
#che viene cancellata a fine scansione (RF-20): deve restare tra una scansione e l'altra.
DEFAULT_HISTORY_PATH = Path("/tmp/twinshell/sqli_history.json")


#----------------------------------------------------------------------
#BLOCCO 1: RECORD DI UNA SINGOLA FAMIGLIA
@dataclass
class AttackHistoryRecord:
    """Conteggi storici di una famiglia di attacco (RF-11)."""

    family: AttackFamily
    attempts: int = 0
    successes: int = 0
    last_update: float = 0.0

    def success_rate(self) -> float:
        """Tentativi confermati sul totale; 0.0 se la famiglia non e' mai stata provata."""
        if self.attempts == 0:
            return 0.0
        return self.successes / self.attempts

    def register(self, success: bool) -> None:
        """Aggiorna i conteggi dopo un test (RF-11)."""
        self.attempts += 1
        if success:
            self.successes += 1
        self.last_update = time.time()


#----------------------------------------------------------------------
#BLOCCO 2: STORICO COMPLETO (tutte le famiglie) CON PERSISTENZA
class AttackHistory:
    """Storico di tutte le famiglie, caricato da file e salvato a ogni aggiornamento.

    Un Lock protegge sia la memoria sia la scrittura del file: piu' scansioni
    simultanee (RNF-05) possono aggiornare lo storico, e l'aggiornamento deve
    essere atomico (come richiesto dal diagramma delle classi del documento)."""

    def __init__(self, path: Path = DEFAULT_HISTORY_PATH):
        self._path = Path(path)
        self._lock = threading.Lock()
        #Parto da tutte le famiglie a zero, poi sovrascrivo con cio' che c'e' su file.
        self._records: dict[AttackFamily, AttackHistoryRecord] = {
            fam: AttackHistoryRecord(fam) for fam in AttackFamily
        }
        self._load()

    #SOTTOBLOCCO 2.1: lettura/scrittura del file
    def _load(self) -> None:
        """Carica lo storico dal file. Se manca o e' illeggibile, parte da zero.

        Uno storico corrotto non deve far fallire la scansione (RU-03): si registra
        l'anomalia nel log e si riparte da zero."""
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log.warning("storico SQLi illeggibile (%s): riparto da zero", exc)
            return
        for key, values in data.items():
            try:
                fam = AttackFamily(key)
            except ValueError:
                continue  # una famiglia non piu' esistente: la ignoro
            self._records[fam] = AttackHistoryRecord(
                family=fam,
                attempts=int(values.get("attempts", 0)),
                successes=int(values.get("successes", 0)),
                last_update=float(values.get("last_update", 0.0)),
            )

    def _save(self) -> None:
        """Scrive lo storico su file in modo atomico (prima su un file temporaneo)."""
        data = {
            fam.value: {
                "attempts": rec.attempts,
                "successes": rec.successes,
                "last_update": rec.last_update,
            }
            for fam, rec in self._records.items()
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        #Scrivo su un file temporaneo e poi lo rinomino: se il processo muore a meta'
        #scrittura, lo storico vecchio resta integro invece di corrompersi.
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self._path)

    #SOTTOBLOCCO 2.2: interfaccia usata dal motore
    def register(self, family: AttackFamily, success: bool) -> None:
        """Registra l'esito di un test e salva (RF-11)."""
        with self._lock:
            self._records[family].register(success)
            self._save()

    def record_for(self, family: AttackFamily) -> AttackHistoryRecord:
        """Copia del record di una famiglia (sola lettura per chi chiama)."""
        with self._lock:
            rec = self._records[family]
            return AttackHistoryRecord(rec.family, rec.attempts, rec.successes, rec.last_update)

    def prioritized_order(self) -> list[AttackFamily]:
        """Famiglie ordinate per tasso di successo decrescente (RF-12).

        A parita' di tasso (in particolare a storico vuoto, dove tutte valgono 0)
        si mantiene l'ordine di RF-09: sorted e' stabile, quindi partendo da
        DEFAULT_ORDER le famiglie pari restano nell'ordine di dichiarazione."""
        with self._lock:
            rates = {fam: rec.success_rate() for fam, rec in self._records.items()}
        return sorted(DEFAULT_ORDER, key=lambda fam: rates[fam], reverse=True)