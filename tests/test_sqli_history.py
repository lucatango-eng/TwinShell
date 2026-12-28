#Test dello storico e della prioritizzazione (backend/sqli/history.py).
#Non toccano il database: lo storico e' un file JSON.

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from backend.orchestrator.models import AttackFamily
from backend.sqli import payloads
from backend.sqli.history import AttackHistory, AttackHistoryRecord


class TestAttackHistoryRecord(unittest.TestCase):
    def test_success_rate_senza_tentativi(self):
        rec = AttackHistoryRecord(AttackFamily.UNION_BASED)
        self.assertEqual(rec.success_rate(), 0.0)

    def test_register_aggiorna_i_conteggi(self):
        rec = AttackHistoryRecord(AttackFamily.UNION_BASED)
        rec.register(True)
        rec.register(False)
        self.assertEqual(rec.attempts, 2)
        self.assertEqual(rec.successes, 1)
        self.assertEqual(rec.success_rate(), 0.5)


class TestAttackHistory(unittest.TestCase):
    def setUp(self):
        self.path = pathlib.Path(tempfile.mkdtemp()) / "sqli_history.json"

    def test_storico_vuoto_segue_ordine_rf09(self):
        #RF-12: a storico vuoto l'ordine e' quello di RF-09 (ordine di dichiarazione).
        h = AttackHistory(self.path)
        self.assertEqual(h.prioritized_order(), list(payloads.DEFAULT_ORDER))

    def test_prioritizzazione_per_tasso_di_successo(self):
        h = AttackHistory(self.path)
        #time_blind: 2/2 = 100%, boolean: 1/2 = 50%, union: 0/1 = 0%
        h.register(AttackFamily.TIME_BLIND, True)
        h.register(AttackFamily.TIME_BLIND, True)
        h.register(AttackFamily.BOOLEAN_BLIND, True)
        h.register(AttackFamily.BOOLEAN_BLIND, False)
        h.register(AttackFamily.UNION_BASED, False)
        ordine = h.prioritized_order()
        self.assertEqual(ordine[0], AttackFamily.TIME_BLIND)
        self.assertEqual(ordine[1], AttackFamily.BOOLEAN_BLIND)

    def test_persistenza_tra_due_caricamenti(self):
        #RF-11: lo storico deve sopravvivere a una nuova scansione (nuovo oggetto, stesso file).
        h1 = AttackHistory(self.path)
        h1.register(AttackFamily.TIME_BLIND, True)
        h2 = AttackHistory(self.path)
        self.assertEqual(h2.record_for(AttackFamily.TIME_BLIND).successes, 1)

    def test_file_corrotto_riparte_da_zero(self):
        #Uno storico illeggibile non deve far fallire la scansione (RU-03).
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("non-e-json {{{", encoding="utf-8")
        h = AttackHistory(self.path)  # non deve sollevare eccezioni
        self.assertEqual(h.prioritized_order(), list(payloads.DEFAULT_ORDER))


if __name__ == "__main__":
    unittest.main()