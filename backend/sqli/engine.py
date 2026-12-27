#MOTORE DI SQL INJECTION (RF-09, RF-10, RF-12)
#
#E' il cuore della parte SQLi. L'orchestratore crea la replica isolata del database e
#consegna i dati di connessione (host, porta, utente, password) in un DatabaseConnection;
#il motore si collega a quella replica e prova i sei tipi di SQL injection.
#
#Metodo di conferma (RF-10): il motore NON stima se una richiesta "sembra" pericolosa.
#Costruisce una query volutamente vulnerabile (input concatenato tra apici), la esegue
#una prima volta con un input innocuo (query di controllo) e poi con il payload, e
#confronta le due risposte. L'attacco e' confermato solo se la replica si comporta in
#modo diverso: contenuto diverso, un errore, oppure un ritardo (pg_sleep). Il test gira
#sulla replica isolata, quindi non tocca i dati di produzione.
#
#Su quale query si inietta: il motore cerca nella replica una tabella con una colonna di
#testo e costruisce la query su quella (caso realistico). Se il dump non ha tabelle adatte,
#usa una query sintetica autocontenuta, cosi' il motore gira comunque (utile per T5, quando
#la replica reale dell'orchestratore non e' ancora pronta). Vedi backend/sqli/README.md.
#
#Contratto (dal riparto dei ruoli del gruppo):
#    run(conn, session, env) -> list[DetectedEvent]
#    conn    : DatabaseConnection (backend.orchestrator.models)
#    session : ScanSession dell'orchestratore; da' checkpoint() per il timeout (RF-21)
#              e ensure_alive(env) per il guasto della replica (RF-22). Puo' essere None
#              nei test isolati del motore (T5): in quel caso i controlli vengono saltati.
#    env     : Environment della replica (backend.orchestrator.models)
#Gli eventi vengono restituiti (non scritti nel record): sara' l'integrazione (T10) a
#inoltrarli al ScanRecord e al calcolo del rischio (T6).

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import psycopg2

from backend.orchestrator.models import (
    AttackFamily,
    DatabaseConnection,
    DetectedEvent,
    Environment,
    EventKind,
)
from backend.sqli import payloads
from backend.sqli.history import AttackHistory

log = logging.getLogger(__name__)

AREA = "Database"


#----------------------------------------------------------------------
#BLOCCO 1: BERSAGLIO DELLA QUERY
#Rappresenta la query vulnerabile su cui si inietta: una colonna di testo di una tabella
#della replica, oppure una query sintetica di ripiego.
@dataclass(frozen=True)
class Target:
    schema: str | None
    table: str | None
    column: str | None

    @property
    def is_synthetic(self) -> bool:
        return self.table is None

    def describe(self) -> str:
        if self.is_synthetic:
            return "query sintetica (nessuna tabella di testo nel dump)"
        return f'colonna "{self.schema}"."{self.table}"."{self.column}"'

    def query_with(self, raw_input: str) -> str:
        """Costruisce la query concatenando l'input (qui sta la vulnerabilita' simulata)."""
        if self.is_synthetic:
            return f"SELECT 'twinshell_probe' WHERE 'twinshell_probe' = '{raw_input}'"
        col = _quote_ident(self.column)
        rel = f"{_quote_ident(self.schema)}.{_quote_ident(self.table)}"
        return f"SELECT {col} FROM {rel} WHERE {col} = '{raw_input}'"


def _quote_ident(name: str) -> str:
    """Racchiude un identificatore tra doppi apici (lo prendiamo dal catalogo, ma lo citiamo comunque)."""
    return '"' + name.replace('"', '""') + '"'

#----------------------------------------------------------------------
#BLOCCO 2: ESITO DI UNA SINGOLA ESECUZIONE
@dataclass(frozen=True)
class QueryOutcome:
    ok: bool            # True se la query e' andata a buon fine, False se ha dato errore
    rows: int | None    # numero di righe restituite (None se la query non restituisce righe)
    elapsed: float      # secondi impiegati
    error: str | None   # nome dell'errore del database, se c'e' stato

