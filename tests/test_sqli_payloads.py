#Test della libreria dei payload (backend/sqli/payloads.py).
#Non toccano il database: verificano solo che i payload siano ben formati e ordinati.

import pathlib
import sys
import unittest

#I moduli si importano come 'backend...': aggiungo la radice della repo al path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from backend.orchestrator.models import AttackFamily
from backend.sqli import payloads


class TestPayloads(unittest.TestCase):
    def setUp(self):
        self.probes = payloads.build_probes()

    def test_un_probe_per_ogni_famiglia(self):
        #RF-09: devono esserci tutte e sei le famiglie, una sola volta ciascuna.
        famiglie = [p.family for p in self.probes]
        self.assertEqual(len(famiglie), 6)
        self.assertEqual(set(famiglie), set(AttackFamily))

    def test_ordine_di_partenza_uguale_a_rf09(self):
        #L'ordine dei probe segue la dichiarazione dell'enum (ordine RF-09/RF-12 a storico vuoto).
        ordine = tuple(p.family for p in self.probes)
        self.assertEqual(ordine, payloads.DEFAULT_ORDER)
        self.assertEqual(ordine, tuple(AttackFamily))

    def test_tecniche_valide(self):
        valide = {"boolean", "content", "error", "time"}
        for p in self.probes:
            self.assertIn(p.technique, valide, f"tecnica sconosciuta in {p.family}")

    def test_boolean_ha_due_input_gli_altri_uno(self):
        for p in self.probes:
            attesi = 2 if p.technique == "boolean" else 1
            self.assertEqual(len(p.inputs), attesi, f"{p.family} dovrebbe avere {attesi} input")

    def test_i_payload_rompono_la_stringa(self):
        #Ogni payload deve contenere un apice per uscire dal letterale di stringa.
        for p in self.probes:
            for inp in p.inputs:
                self.assertIn("'", inp, f"il payload di {p.family} non chiude l'apice")

    def test_ritardo_e_soglia_coerenti(self):
        #La soglia di conferma temporale deve stare sotto il ritardo richiesto.
        self.assertLess(
            payloads.TIME_DELAY_SECONDS * payloads.TIME_CONFIRM_RATIO,
            payloads.TIME_DELAY_SECONDS,
        )


if __name__ == "__main__":
    unittest.main()