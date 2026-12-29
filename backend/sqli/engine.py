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

#----------------------------------------------------------------------
#BLOCCO 3: IL MOTORE
class SqlInjectionEngine:
    """Esegue i test di SQL injection su una replica del database (RF-09, RF-10, RF-12)."""

    def __init__(self, history: AttackHistory | None = None):
        #Lo storico e' condiviso tra scansioni (RF-11/RF-12). Se non viene passato, se ne
        #usa uno con il percorso di default.
        self._history = history or AttackHistory()

    #SOTTOBLOCCO 3.1: punto di ingresso
    def run(self, conn: DatabaseConnection, session, env: Environment) -> list[DetectedEvent]:
        """Prova le sei famiglie sulla replica e restituisce gli eventi confermati."""
        threshold = payloads.TIME_DELAY_SECONDS * payloads.TIME_CONFIRM_RATIO
        connection = self._connect(conn)
        try:
            target = self._choose_target(connection)
            log.info("SQLi: bersaglio = %s", target.describe())
            #Se nel dump non c'e' una colonna di testo su cui iniettare, non esiste un
            #punto di iniezione realistico: non si conferma nulla. Senza questo controllo
            #la query sintetica di ripiego (vulnerabile per costruzione) confermerebbe
            #tutte le famiglie anche su un database innocuo (falsi positivi). Vedi README.
            if target.is_synthetic:
                log.info("SQLi: nessuna colonna di testo nel dump, nessun test eseguito")
                return []
            control = self._execute(connection, target, payloads.CONTROL_INPUT)

            events: list[DetectedEvent] = []
            #RF-12: le famiglie piu' efficaci in passato vengono provate per prime.
            for family in self._history.prioritized_order():
                self._checkpoint(session)        # RF-21: interrompe subito se e' scaduto il tempo
                self._ensure_alive(session, env)  # RF-22: la replica non deve essere morta
                probe = _PROBE_BY_FAMILY[family]
                confirmed, detail = self._run_probe(connection, target, probe, control, threshold)
                self._history.register(family, confirmed)  # RF-11
                log.info("SQLi: %s -> %s", family.value, "CONFERMATO" if confirmed else "non vulnerabile")
                if confirmed:
                    events.append(
                        DetectedEvent(EventKind.SQL_INJECTION, AREA, detail, family=family)
                    )
            return events
        finally:
            connection.close()

    #SOTTOBLOCCO 3.2: connessione alla replica
    def _connect(self, conn: DatabaseConnection):
        #statement_timeout: una singola query non deve restare appesa all'infinito. Lo teniamo
        #sopra il ritardo degli attacchi time-based, che devono poter dormire senza essere uccisi.
        timeout_ms = int((payloads.TIME_DELAY_SECONDS + 10) * 1000)
        connection = psycopg2.connect(
            host=conn.host,
            port=conn.port,
            dbname=conn.database,
            user=conn.user,
            password=conn.password,
            connect_timeout=10,
            options=f"-c statement_timeout={timeout_ms}",
        )
        #autocommit: ogni query e' indipendente, cosi' un payload che provoca un errore
        #(error-based) non lascia una transazione "sporca" che farebbe fallire i payload dopo.
        connection.autocommit = True
        return connection

    #SOTTOBLOCCO 3.3: scelta del bersaglio
    def _choose_target(self, connection) -> Target:
        sql = """
            SELECT c.table_schema, c.table_name, c.column_name
            FROM information_schema.columns c
            JOIN information_schema.tables t
              ON t.table_schema = c.table_schema AND t.table_name = c.table_name
            WHERE t.table_type = 'BASE TABLE'
              AND c.table_schema NOT IN ('pg_catalog', 'information_schema')
              AND c.data_type IN ('text', 'character varying', 'character', 'citext')
            ORDER BY c.table_schema, c.table_name, c.ordinal_position
            LIMIT 1
        """
        try:
            with connection.cursor() as cur:
                cur.execute(sql)
                row = cur.fetchone()
        except psycopg2.Error as exc:
            log.warning("SQLi: introspezione fallita (%s), uso la query sintetica", exc)
            row = None
        if row is None:
            return Target(None, None, None)
        return Target(schema=row[0], table=row[1], column=row[2])

    #SOTTOBLOCCO 3.4: esecuzione di una query e misura
    def _execute(self, connection, target: Target, raw_input: str) -> QueryOutcome:
        query = target.query_with(raw_input)
        start = time.monotonic()
        try:
            with connection.cursor() as cur:
                cur.execute(query)
                rows = len(cur.fetchall()) if cur.description is not None else None
            return QueryOutcome(True, rows, time.monotonic() - start, None)
        except psycopg2.Error as exc:
            return QueryOutcome(False, None, time.monotonic() - start, type(exc).__name__)

    #SOTTOBLOCCO 3.5: conferma di un probe secondo la sua tecnica (RF-10)
    def _run_probe(self, connection, target, probe, control: QueryOutcome, threshold: float):
        if probe.technique == "boolean":
            true_out = self._execute(connection, target, probe.inputs[0])
            false_out = self._execute(connection, target, probe.inputs[1])
            confirmed = true_out.ok and false_out.ok and true_out.rows != false_out.rows
            detail = f"{probe.label} — vero: {true_out.rows} righe, falso: {false_out.rows} righe"
            return confirmed, detail

        out = self._execute(connection, target, probe.inputs[0])

        if probe.technique == "content":
            confirmed = out.ok and control.ok and out.rows != control.rows
            detail = f"{probe.label} — payload: {out.rows} righe, controllo: {control.rows} righe"
            return confirmed, detail

        if probe.technique == "error":
            confirmed = control.ok and not out.ok
            detail = f"{probe.label} — errore del database: {out.error}"
            return confirmed, detail

        if probe.technique == "time":
            confirmed = out.ok and out.elapsed >= threshold
            detail = f"{probe.label} — risposta in {out.elapsed:.2f} s (soglia {threshold:.2f} s)"
            return confirmed, detail

        raise ValueError(f"tecnica di conferma sconosciuta: {probe.technique}")

    #SOTTOBLOCCO 3.6: ganci verso la ScanSession (tolleranti al caso session=None, per T5)
    @staticmethod
    def _checkpoint(session) -> None:
        if session is not None and hasattr(session, "checkpoint"):
            session.checkpoint()  # solleva ScanTimeout se la scansione e' stata interrotta (RF-21)

    @staticmethod
    def _ensure_alive(session, env) -> None:
        if session is not None and hasattr(session, "ensure_alive"):
            session.ensure_alive(env)  # solleva EnvironmentCrashed se la replica e' morta (RF-22)


#Mappa famiglia -> probe, costruita una volta sola dall'elenco ordinato di payloads.py.
_PROBE_BY_FAMILY: dict[AttackFamily, payloads.Probe] = {p.family: p for p in payloads.build_probes()}