#Test del motore (backend/sqli/engine.py).
#
#Due livelli:
# 1) Logica di conferma (RF-10) SENZA database: si sostituisce _execute con esiti finti,
#    cosi' si verifica la regola di ciascuna tecnica in modo rapido e deterministico.
# 2) Integrazione su un PostgreSQL vero: si salta da solo se nessun database e' raggiungibile
#    (variabili TWINSHELL_TEST_DB_* o default localhost:5432).

import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from backend.orchestrator.models import AttackFamily, DatabaseConnection, Environment, EnvironmentKind, EventKind
from backend.sqli import payloads
from backend.sqli.engine import QueryOutcome, SqlInjectionEngine, Target, _PROBE_BY_FAMILY
from backend.sqli.history import AttackHistory


def _engine_con_esiti(esiti: dict[str, QueryOutcome]) -> SqlInjectionEngine:
    """Motore con _execute finto: restituisce l'esito gia' pronto per ogni input."""
    eng = SqlInjectionEngine(history=AttackHistory(pathlib.Path(tempfile.mkdtemp()) / "h.json"))
    eng._execute = lambda connection, target, raw_input: esiti[raw_input]
    return eng


class TestLogicaDiConferma(unittest.TestCase):
    """Verifica RF-10 su ogni tecnica, senza database."""

    def setUp(self):
        self.soglia = payloads.TIME_DELAY_SECONDS * payloads.TIME_CONFIRM_RATIO

    def _verdetto(self, famiglia, esiti, control):
        eng = _engine_con_esiti(esiti)
        return eng._run_probe(None, None, _PROBE_BY_FAMILY[famiglia], control, self.soglia)

    def test_boolean_confermato_se_le_righe_differiscono(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.BOOLEAN_BLIND]
        vero, falso = probe.inputs
        confermato, _ = self._verdetto(
            AttackFamily.BOOLEAN_BLIND,
            {vero: QueryOutcome(True, 3, 0.0, None), falso: QueryOutcome(True, 0, 0.0, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertTrue(confermato)

    def test_boolean_non_confermato_se_le_righe_coincidono(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.BOOLEAN_BLIND]
        vero, falso = probe.inputs
        confermato, _ = self._verdetto(
            AttackFamily.BOOLEAN_BLIND,
            {vero: QueryOutcome(True, 0, 0.0, None), falso: QueryOutcome(True, 0, 0.0, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertFalse(confermato)

    def test_content_confermato_se_contenuto_diverso_dal_controllo(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.UNION_BASED]
        confermato, _ = self._verdetto(
            AttackFamily.UNION_BASED,
            {probe.inputs[0]: QueryOutcome(True, 1, 0.0, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertTrue(confermato)

    def test_content_non_confermato_se_uguale_al_controllo(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.UNION_BASED]
        confermato, _ = self._verdetto(
            AttackFamily.UNION_BASED,
            {probe.inputs[0]: QueryOutcome(True, 0, 0.0, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertFalse(confermato)

    def test_error_confermato_se_payload_da_errore_e_controllo_no(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.ERROR_BASED]
        confermato, _ = self._verdetto(
            AttackFamily.ERROR_BASED,
            {probe.inputs[0]: QueryOutcome(False, None, 0.0, "InvalidTextRepresentation")},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertTrue(confermato)

    def test_time_confermato_se_ritardo_oltre_soglia(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.TIME_BLIND]
        confermato, _ = self._verdetto(
            AttackFamily.TIME_BLIND,
            {probe.inputs[0]: QueryOutcome(True, 1, payloads.TIME_DELAY_SECONDS, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertTrue(confermato)

    def test_time_non_confermato_se_risposta_rapida(self):
        probe = _PROBE_BY_FAMILY[AttackFamily.TIME_BLIND]
        confermato, _ = self._verdetto(
            AttackFamily.TIME_BLIND,
            {probe.inputs[0]: QueryOutcome(True, 1, 0.0, None)},
            QueryOutcome(True, 0, 0.0, None),
        )
        self.assertFalse(confermato)


class TestNessunBersaglio(unittest.TestCase):
    """Se nel dump non c'e' una colonna di testo, non esiste un punto di iniezione:
    il motore non deve confermare nulla (altrimenti la query sintetica, vulnerabile
    per costruzione, produrrebbe falsi positivi su un database innocuo)."""

    def test_bersaglio_sintetico_non_conferma_nulla(self):
        eng = SqlInjectionEngine(history=AttackHistory(pathlib.Path(tempfile.mkdtemp()) / "h.json"))

        class _ConnFinta:
            def close(self):
                pass

        #Si evita il database vero: la connessione e' finta e il bersaglio e' sintetico.
        eng._connect = lambda conn: _ConnFinta()
        eng._choose_target = lambda connection: Target(schema=None, table=None, column=None)
        eventi = eng.run(conn=None, session=None, env=None)
        self.assertEqual(eventi, [])


def _prova_connessione():
    """Restituisce un DatabaseConnection se un Postgres di test risponde, altrimenti None."""
    try:
        import psycopg2
    except ImportError:
        return None
    conn = DatabaseConnection(
        host=os.environ.get("TWINSHELL_TEST_DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("TWINSHELL_TEST_DB_PORT", "5432")),
        database=os.environ.get("TWINSHELL_TEST_DB_NAME", "postgres"),
        user=os.environ.get("TWINSHELL_TEST_DB_USER", "twinshell"),
        password=os.environ.get("TWINSHELL_TEST_DB_PASSWORD", ""),
        network="test",
    )
    try:
        c = psycopg2.connect(host=conn.host, port=conn.port, dbname=conn.database,
                             user=conn.user, password=conn.password, connect_timeout=3)
        c.close()
        return conn
    except Exception:
        return None


_TEST_CONN = _prova_connessione()


@unittest.skipUnless(_TEST_CONN, "nessun PostgreSQL di test raggiungibile: test di integrazione saltato")
class TestIntegrazioneSuPostgres(unittest.TestCase):
    """Collaudo end-to-end su una replica PostgreSQL vera."""

    def setUp(self):
        import psycopg2
        self.conn = _TEST_CONN
        c = psycopg2.connect(host=self.conn.host, port=self.conn.port, dbname=self.conn.database,
                             user=self.conn.user, password=self.conn.password)
        c.autocommit = True
        with c.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS twinshell_test_utenti (username text, email text)")
            cur.execute("TRUNCATE twinshell_test_utenti")
            cur.execute("INSERT INTO twinshell_test_utenti VALUES ('mario','m@x.it'),('luigi','l@x.it')")
        c.close()

    def test_run_conferma_le_famiglie_su_tabella_vulnerabile(self):
        env = Environment("itest", EnvironmentKind.DB_REPLICA, "c", "db", "test")
        eng = SqlInjectionEngine(history=AttackHistory(pathlib.Path(tempfile.mkdtemp()) / "h.json"))
        eventi = eng.run(self.conn, session=None, env=env)

        confermate = {e.family for e in eventi}
        #Le due tecniche deterministiche (nessun timing) devono sempre confermarsi.
        self.assertIn(AttackFamily.BOOLEAN_BLIND, confermate)
        self.assertIn(AttackFamily.UNION_BASED, confermate)
        self.assertGreaterEqual(len(eventi), 4)
        for e in eventi:
            self.assertEqual(e.kind, EventKind.SQL_INJECTION)
            self.assertEqual(e.area, "Database")


if __name__ == "__main__":
    unittest.main()